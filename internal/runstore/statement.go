package runstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/strictjson"
)

// Statement is a projection of the bytes verified by the caller. It
// neither establishes signer authority nor decides which generation wins.
type Statement struct {
	Host     string                              `json:"host"`
	Stamp    string                              `json:"exported_at"`
	Digest   string                              `json:"digest"`
	Pins     []ImportRow                         `json:"pins"`
	Installs collection[[]string]                `json:"installs"`
	Closures collection[map[string]confirmation] `json:"closures"`
}

type collection[T any] struct {
	Valid  T        `json:"valid"`
	Errors []string `json:"errors"`
}

type confirmation struct {
	Advisories []string `json:"advisories"`
	Wait       bool     `json:"wait"`
}

var (
	signedDay   = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
	signedStamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(Z|[+-][0-9]{2}:[0-9]{2})$`)
	signedHost  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// ReadStatement keeps jq's last-member semantics outside closure_allowances.
// A duplicate anywhere in that member invalidates that collection alone.
// GNU date still checks the calendar and compares instants in both layouts.
func ReadStatement(raw []byte, origin string) (Statement, error) {
	var s Statement
	var doc map[string]json.RawMessage
	var schema string
	if !signedHost.MatchString(origin) || !utf8.Valid(raw) || json.Unmarshal(raw, &doc) != nil ||
		json.Unmarshal(doc["schema"], &schema) != nil || schema != "safe-host-allow-export/2" ||
		json.Unmarshal(doc["host"], &s.Host) != nil || s.Host != origin ||
		json.Unmarshal(doc["exported_at"], &s.Stamp) != nil || !signedStamp.MatchString(s.Stamp) {
		return Statement{}, errInvalid
	}
	pins, err := importRows(doc["packages"], true)
	if err != nil {
		return Statement{}, err
	}
	repeated := false
	if doc["closure_allowances"] != nil {
		paths, err := strictjson.RepeatedMemberPaths(raw)
		if err != nil {
			return Statement{}, err
		}
		for _, p := range paths {
			if len(p) > 0 && p[0] == "closure_allowances" {
				repeated = true
				break
			}
		}
	}
	s.Digest = fmt.Sprintf("%x", sha256.Sum256(raw))
	s.Pins = pins
	s.Installs = statementInstalls(doc["install_allowances"])
	s.Closures = statementClosures(doc["closure_allowances"], repeated)
	return s, nil
}

func allowedVerdict(v string) bool {
	switch v {
	case "GO", "WARN_TOLERATED", "WARN_TTY_OVERRIDE", "GO_SOCKET_DECLINED", "GO_PENDING_CONFIRMED":
		return true
	}
	return false
}

// Missing means an older writer. An explicit null is a malformed list.
func statementList(raw json.RawMessage) ([]any, bool) {
	if raw == nil {
		return nil, true
	}
	var items []any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&items) != nil || items == nil {
		return nil, false
	}
	return items, true
}

func installField(v any) string {
	s, _ := v.(string)
	if strings.ContainsAny(s, "\x00\r\n") {
		return ""
	}
	return s
}

func label(s string) string {
	if s == "" {
		return "?"
	}
	return s
}

func statementInstalls(raw json.RawMessage) collection[[]string] {
	out := collection[[]string]{[]string{}, []string{}}
	items, ok := statementList(raw)
	if !ok {
		out.Errors = append(out.Errors, "install_allowances is not an array; ignoring the field")
		return out
	}
	for _, v := range items {
		row, _ := v.(map[string]any)
		eco, name := installField(row["ecosystem"]), installField(row["name"])
		version, verdict := installField(row["version"]), installField(row["verdict"])
		if eco == "" || name == "" || strings.IndexFunc(name, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 || !exactAllowance(version) || !allowedVerdict(verdict) {
			out.Errors = append(out.Errors, fmt.Sprintf("skipped malformed install allowance (ecosystem=%s name=%s version=%s verdict=%s)", label(eco), label(name), label(version), label(verdict)))
			continue
		}
		out.Valid = append(out.Valid, canonicalEcosystem(eco)+":"+name+"@"+version)
	}
	slices.Sort(out.Valid)
	out.Valid = slices.Compact(out.Valid)
	return out
}

func closureIdentity(row map[string]any) (identity, bool) {
	eco, e := row["ecosystem"].(string)
	name, n := row["name"].(string)
	version, v := row["version"].(string)
	return identity{eco, name, version}, e && n && v
}

// Keep diagnostics positional. Never include a malformed field in one.
func closureReason(row map[string]any, id identity, c *confirmation) string {
	if row == nil {
		return "the entry is not an object"
	}
	if len(row) != 6 || !slices.Equal(slices.Sorted(maps.Keys(row)), []string{"advisories", "allowed", "ecosystem", "name", "version", "wait"}) {
		return "the members are not exactly advisories, allowed, ecosystem, name, version, wait"
	}
	if id.Ecosystem != "npm" {
		return "the ecosystem is not npm"
	}
	if !projectlane.ValidClosureName(id.Name) {
		return "the name is not a package name"
	}
	if !projectlane.ExactClosureVersion(id.Version) {
		return "the version is not an exact version"
	}
	wait, ok := row["wait"].(bool)
	if !ok {
		return "wait is not a boolean"
	}
	ids, ok := row["advisories"].([]any)
	if !ok {
		return "advisories is not a list"
	}
	if len(ids) > projectlane.MaxClosureAdvisories {
		return "more than 64 advisories"
	}
	names := make([]string, len(ids))
	for i, v := range ids {
		s, _ := v.(string)
		if !projectlane.ValidClosureAdvisoryID(s) {
			return "an advisory identifier is outside the record grammar"
		}
		names[i] = s
	}
	slices.Sort(names)
	if len(slices.Compact(names)) != len(ids) {
		return "an advisory identifier is repeated"
	}
	if !wait && len(ids) == 0 {
		return "the entry answers nothing"
	}
	allowed, ok := row["allowed"].(string)
	if !ok || utf8.RuneCountInString(allowed) > 64 || strings.IndexFunc(allowed, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return "allowed is not a plain timestamp string"
	}
	*c = confirmation{names, wait}
	return ""
}

func statementClosures(raw json.RawMessage, repeated bool) collection[map[string]confirmation] {
	out := collection[map[string]confirmation]{map[string]confirmation{}, []string{}}
	if repeated {
		out.Errors = append(out.Errors, "closure_allowances contains repeated JSON keys; ignoring the field")
		return out
	}
	items, ok := statementList(raw)
	if !ok {
		out.Errors = append(out.Errors, "closure_allowances is not an array; ignoring the field")
		return out
	}
	// Group by all three strings before validation. Even an invalid sibling
	// disqualifies every confirmation for the same artifact.
	groups := map[identity][]string{}
	for i, v := range items {
		row, _ := v.(map[string]any)
		if id, ok := closureIdentity(row); ok {
			groups[id] = append(groups[id], strconv.Itoa(i+1))
		}
	}
	for i, v := range items {
		row, _ := v.(map[string]any)
		id, ok := closureIdentity(row)
		if ok && len(groups[id]) > 1 {
			continue
		}
		var c confirmation
		if why := closureReason(row, id, &c); why != "" {
			out.Errors = append(out.Errors, fmt.Sprintf("skipped malformed closure confirmation (entry %d of %d: %s)", i+1, len(items), why))
			continue
		}
		out.Valid["npm:"+id.Name+"@"+id.Version] = c
	}
	for _, id := range slices.SortedFunc(maps.Keys(groups), identity.compare) {
		if pos := groups[id]; len(pos) > 1 {
			out.Errors = append(out.Errors, fmt.Sprintf("skipped closure confirmations for one artifact (entries %s of %d: two or more entries for one artifact; granting nothing)", strings.Join(pos, ", "), len(items)))
		}
	}
	return out
}
