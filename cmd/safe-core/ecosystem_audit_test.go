package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/ecoaudit"
)

func TestAuditCommands(t *testing.T) {
	dir := t.TempDir()
	stem := filepath.Join(dir, "record")
	write := func(suffix, body string) {
		if err := os.WriteFile(stem+suffix, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	runAudit := func(success bool, input string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		rc := ecosystemAudit(args, strings.NewReader(input), &out)
		if (rc == 0) != success || !success && out.Len() != 0 || success && !json.Valid(out.Bytes()) {
			t.Fatalf("%v: rc %d, output %q", args, rc, out.String())
		}
		return out.String()
	}
	for _, suffix := range []string{"", ".1", ".2"} {
		write(".stderr"+suffix, "")
	}
	write(".raw", `{"metadata":{"vulnerabilities":{"low":1}}}`)
	single := runAudit(true, "", "audit-normalize", "npm-audit", stem, "1")
	write("", single)
	group := runAudit(true, "", "audit-rows", "packages/a & b", stem)
	empty := runAudit(true, "", "audit-rows", ".")
	result := runAudit(true, empty+group, "audit-workspaces", dir, "2")
	var rows []ecoaudit.Row
	if json.Unmarshal([]byte(result), &rows) != nil || len(rows) != 1 || rows[0].Root != "packages/a & b" || rows[0].Low != 1 {
		t.Fatal(result)
	}
	if runAudit(true, "", "audit-workspaces", dir, "0") != "[]\n" {
		t.Fatal("empty scan")
	}
	for _, input := range []string{"", "null", "[null]", "[{}]", "[] []", "[] {", "[] bad"} {
		runAudit(false, input, "audit-workspaces", dir, "1")
	}
	runAudit(false, group, "audit-workspaces", dir, "2")
	runAudit(false, group, "audit-workspaces", "relative", "1")
	for _, body := range []string{"", single + single, `{"scanner":"npm-audit","status":"ok"}`, "null"} {
		write("", body)
		runAudit(false, "", "audit-rows", ".", stem)
	}
	runAudit(false, "", "audit-normalize", "npm-audit", stem, "256")
	runAudit(false, "", "audit-normalize", "unknown", stem, "0")
	write(".raw.1", "[]")
	write(".raw.2", "invalid")
	partial := runAudit(true, "a\0000\000dir/b name/\0002\000", "audit-normalize", "pip-audit", stem)
	if !strings.Contains(partial, `"status":"partial"`) || !strings.Contains(partial, "failed for: b name (exit 2)") {
		t.Fatal(partial)
	}
	for _, input := range []string{"", "a\0000", "a\000", "a\0000\000b\0002\000c\0000\000"} {
		runAudit(false, input, "audit-normalize", "pip-audit", stem)
	}
	if err := os.Symlink(stem+".raw", stem+"link.raw"); err != nil {
		t.Fatal(err)
	}
	write("link.stderr", "")
	runAudit(false, "", "audit-normalize", "npm-audit", stem+"link", "0")
}
