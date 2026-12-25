package scancache

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/superbiche/safe/internal/scanreport"
)

// Bump when verdict semantics or the report contract change. v2 introduced
// per-root evidence, v3 read-only Cargo audits, v4 ecosystem attribution,
// v6 exact OSV scores, v7 private names kept from every public service and v8
// the directories that were not entered.
// Advisory database changes are deliberately outside the key. --no-cache
// forces a fresh reading inside this fixed window.
// Earlier entries cannot distinguish a removed requirements.lock from
// one that never existed, even if the remaining key material matches.
const schema = 8
const lifetime = 24 * time.Hour

var validKey = regexp.MustCompile("^[0-9a-f]{64}$")

type Entry struct {
	Request
	Key, Directory string
}

func (e Entry) Path() (string, error) {
	if !validKey.MatchString(e.Key) || e.Directory == "" || !e.Request.valid() {
		return "", errMiss
	}
	return filepath.Join(e.Directory, e.Key+".json"), nil
}

type object = map[string]json.RawMessage

func fields(raw []byte) (object, error) {
	var obj object
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return nil, errMiss
	}
	return obj, nil
}

func counts(raw []byte, names ...string) bool {
	obj, err := fields(raw)
	if err != nil {
		return false
	}
	for _, name := range names {
		var n *int
		if json.Unmarshal(obj[name], &n) != nil || n == nil || *n < 0 {
			return false
		}
	}
	return true
}

func text(raw []byte) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

// Neither Go sources nor the existence of individual directories under
// vendor/ is represented by a dependency key. A failed or partial scanner
// must get another chance, even when its input files have not changed.
func eligible(doc object) bool {
	status, err := fields(doc["tool_status"])
	if err != nil || status["osv-scanner"] == nil || status["syft"] == nil || status["grype"] == nil {
		return false
	}
	for _, raw := range status {
		row, err := fields(raw)
		if err != nil || text(row["status"]) != "ok" {
			return false
		}
	}
	var rows []object
	if json.Unmarshal(doc["ecosystem_audits"], &rows) != nil || rows == nil {
		return false
	}
	for _, row := range rows {
		switch text(row["status"]) {
		case "ok", "covered", "unsupported":
		default:
			return false
		}
		switch text(row["scanner"]) {
		case "", "govulncheck":
			return false
		case "composer-audit":
			if evidence := text(row["evidence"]); evidence != "lock" && evidence != "none" {
				return false
			}
		}
	}
	return true
}

// Parse checks the whole document for duplicate fields. Check required keys
// by exact name as well, so Go zero values cannot disguise missing counts.
func (e Entry) report(raw []byte) (scanreport.Report, object, error) {
	r, err := scanreport.Parse(raw)
	if err != nil {
		return r, nil, err
	}
	doc, err := fields(raw)
	if err != nil || text(doc["machine"]) != e.Machine || text(doc["target"]) != e.Target || text(doc["scan_mode"]) != "deps" ||
		text(doc["verdict"]) != r.Verdict || !counts(doc["summary"], "packages_total") ||
		!counts(doc["cve_scan"], "critical", "high", "medium", "low") ||
		!counts(doc["audit_totals"], "critical") || r.Totals.Critical < r.CVE.Critical || !eligible(doc) {
		return r, nil, errMiss
	}
	return r, doc, nil
}

type envelope struct {
	Schema  int    `json:"schema"`
	Key     string `json:"key"`
	Machine string `json:"machine"`
	Target  string `json:"target"`
	Mode    string `json:"mode"`
	Created int64  `json:"created_epoch"`
}

func (e Entry) Store(raw []byte, now time.Time) error {
	path, err := e.Path()
	if err != nil {
		return err
	}
	_, doc, err := e.report(raw)
	if err == errMiss || err == nil && doc["_cache"] != nil {
		return errors.New("a result of this kind is not kept")
	}
	if err != nil {
		return err
	}
	doc["_cache"], err = json.Marshal(envelope{schema, e.Key, e.Machine, e.Target, "deps", now.Unix()})
	if err != nil {
		return err
	}
	if err = os.MkdirAll(e.Directory, 0700); err != nil {
		return err
	}
	// Stage in the destination directory. A concurrent reader opens either
	// the old complete document or the new one, even across filesystems.
	f, err := os.CreateTemp(e.Directory, ".tmp.*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err = enc.Encode(doc)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func humanAge(seconds int64) string {
	if seconds < 60 {
		return fmt.Sprintf("%ds", seconds)
	}
	if seconds < 3600 {
		return fmt.Sprintf("%dm", seconds/60)
	}
	return fmt.Sprintf("%dh %dm", seconds/3600, seconds%3600/60)
}

// Replay works from the very bytes the caller delivers to --result-out.
func (e Entry) Replay(raw []byte, now time.Time) (string, error) {
	path, err := e.Path()
	if err != nil {
		return "", err
	}
	r, doc, err := e.report(raw)
	if err != nil {
		return "", err
	}
	meta, err := fields(doc["_cache"])
	if err != nil {
		return "", errMiss
	}
	for _, key := range []string{"schema", "key", "machine", "target", "mode", "created_epoch"} {
		if len(meta[key]) == 0 || string(meta[key]) == "null" {
			return "", errMiss
		}
	}
	var stored envelope
	if json.Unmarshal(doc["_cache"], &stored) != nil || stored.Schema != schema || stored.Key != e.Key ||
		stored.Machine != e.Machine || stored.Mode != "deps" || stored.Target != e.Target ||
		stored.Created <= 0 || stored.Created > now.Unix() {
		return "", errMiss
	}
	age := now.Unix() - stored.Created
	if age >= int64(lifetime/time.Second) {
		return "", errMiss
	}
	summary, err := r.Render(path)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("[safe audit] scan cache hit (%s old) — dependency evidence unchanged; --no-cache forces a fresh scan\n%s", humanAge(age), summary), nil
}
