package runstore

import (
	"context"
	"encoding/json"
	"os"
	"time"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/auditfiles"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/strictjson"
)

const signedHostSchema = "safe-host-allow-export/2"

// parseHostExport checks the portable envelope before printing or signing.
// Keep nested fields raw to preserve pin order and number precision.
func parseHostExport(raw []byte) (map[string]json.RawMessage, string, error) {
	doc, err := strictjson.ParseObject(raw)
	if err != nil || !utf8.Valid(raw) || len(doc) != 5 {
		return nil, "", errInvalid
	}
	var schema, day string
	if json.Unmarshal(doc["schema"], &schema) != nil || schema != "safe-host-allow-export/1" ||
		json.Unmarshal(doc["exported"], &day) != nil ||
		!hasContainer(doc["packages"], '{') || !hasContainer(doc["install_allowances"], '[') ||
		!hasContainer(doc["closure_allowances"], '[') {
		return nil, "", errInvalid
	}
	if _, err := time.Parse(time.DateOnly, day); err != nil {
		return nil, "", errInvalid
	}
	return doc, day, nil
}

// ValidHostExport checks the unsigned v1 envelope without changing its bytes.
func ValidHostExport(raw []byte) bool {
	_, _, err := parseHostExport(raw)
	return err == nil
}

// SignedHostExport adds origin metadata to the checked portable export.
func SignedHostExport(raw []byte, host, stamp string) ([]byte, error) {
	doc, day, err := parseHostExport(raw)
	if err != nil || !signedHost.MatchString(host) {
		return nil, errInvalid
	}
	if _, err := followEpoch(stamp); err != nil {
		return nil, errInvalid
	}
	return json.Marshal(struct {
		Schema   string          `json:"schema"`
		Exported string          `json:"exported"`
		Packages json.RawMessage `json:"packages"`
		Installs json.RawMessage `json:"install_allowances"`
		Closures json.RawMessage `json:"closure_allowances"`
		Host     string          `json:"host"`
		Stamp    string          `json:"exported_at"`
	}{signedHostSchema, day, doc["packages"], doc["install_allowances"], doc["closure_allowances"], host, stamp})
}

// The input is a member of an already parsed document.
func hasContainer(raw json.RawMessage, start byte) bool {
	return len(raw) != 0 && raw[0] == start
}

// PublishSigned binds the name to the envelope. GPG owns signing and
// verification. Never re-encode either file after signing. The directory
// lock serializes publishers, but readers can still span the two renames.
func PublishSigned(ctx context.Context, dir, kind, host string, document, signature []byte) error {
	if !signedHost.MatchString(host) || len(signature) == 0 || !utf8.Valid(document) {
		return errInvalid
	}
	doc, err := strictjson.ParseObject(document)
	var schema, origin, stamp string
	if err != nil || json.Unmarshal(doc["schema"], &schema) != nil ||
		json.Unmarshal(doc["host"], &origin) != nil || origin != host ||
		json.Unmarshal(doc["exported_at"], &stamp) != nil {
		return errInvalid
	}
	if _, err := followEpoch(stamp); err != nil {
		return errInvalid
	}
	switch kind {
	case "host-allow":
		if schema != signedHostSchema || !hasContainer(doc["packages"], '{') {
			return errInvalid
		}
	case "private-registries":
		if schema != privtrust.StatementSchema || !hasContainer(doc["registries"], '{') {
			return errInvalid
		}
	default:
		return errInvalid
	}
	name := kind + "." + host + ".json"
	return auditfiles.UpdatePair(ctx, dir, name+".asc", name, func(*os.Root) ([]byte, []byte, error) {
		return signature, document, nil
	})
}
