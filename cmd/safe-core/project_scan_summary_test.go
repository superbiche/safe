package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProjectScanSummaryPrintsCountsAndNamesOfTheKnownSet(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "scan.json")
	doc := `{"audit_totals":{"critical":4,"by_ecosystem":{"npm":{"critical":2},"python":{"critical":1},"ghp_token":{"critical":1}}},` +
		`"tool_status":{"syft":{"status":"error","note":"a note with a token ghp_secret"}}}`
	if err := os.WriteFile(file, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runWithStdin("", "project-scan-summary", "--result", file)
	if code != 0 || stderr != "" {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
	if strings.Contains(stdout, "ghp_") {
		t.Fatalf("free text reached the summary: %s", stdout)
	}
	var got struct {
		Critical     map[string]int `json:"critical"`
		Unattributed int            `json:"unattributed"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatal(err)
	}
	if got.Critical["npm"] != 2 || got.Critical["python"] != 1 || got.Unattributed != 1 {
		t.Fatalf("summary: %s", stdout)
	}
}

func TestProjectScanSummaryRefusesWhatIsNotAResult(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(write("real.json", `{"audit_totals":{"critical":0}}`), link); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"missing":   {"project-scan-summary", "--result", filepath.Join(dir, "none.json")},
		"malformed": {"project-scan-summary", "--result", write("bad.json", "{")},
		"no totals": {"project-scan-summary", "--result", write("empty.json", "{}")},
		"null":      {"project-scan-summary", "--result", write("null.json", `{"audit_totals":{"critical":null}}`)},
		"a link":    {"project-scan-summary", "--result", link},
		"a dir":     {"project-scan-summary", "--result", dir},
	} {
		if code, stdout, _ := runWithStdin("", args...); code != 3 || stdout != "" {
			t.Errorf("%s: code %d, stdout %q", name, code, stdout)
		}
	}
	if code, _, _ := runWithStdin("", "project-scan-summary"); code != 2 {
		t.Errorf("usage: code %d", code)
	}
}

func TestProjectScanSummaryOutModeAssemblesAndRenders(t *testing.T) {
	dir := t.TempDir()
	digest := "sha256:" + strings.Repeat("a", 64)
	judged := filepath.Join(dir, "judged.json")
	if err := os.WriteFile(judged, []byte(`{"target":"`+digest+`","baseline":"none"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result := filepath.Join(dir, "scan-result.json")
	raw := `{"audit_totals":{"critical":2,"by_ecosystem":{"composer":{"critical":1},"npm":{"critical":1}}},` +
		`"tool_status":{"syft":{"status":"skipped","note":"ghp_leak"}},"ecosystem_audits":[],` +
		`"private_npm_filter":{"filtered":true,"omitted":3}}`
	if err := os.WriteFile(result, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "scan.json")

	code, stdout, stderr := runWithStdin("", "project-scan-summary", "--out", out, "--result", result, "--judged", judged, "--before", digest, "--after", digest)
	if code != 0 || stderr != "" {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
	if strings.Contains(stdout, "ghp_leak") {
		t.Fatalf("free text leaked: %q", stdout)
	}
	wantLines := strings.Join([]string{
		"safe: project lane: project scan: 3 private-registry lockfile entry(ies) omitted from npm scanners so no private identity reaches public scanners",
		"safe: project lane: project scan: critical findings: composer 1, npm 1; detail: safe audit repo-audit . --filter-private-npm",
		"safe: project lane: project scan: scanner coverage: syft skipped; that coverage is missing",
	}, "\n") + "\n"
	if stdout != wantLines {
		t.Fatalf("stdout:\n%s\nwant:\n%s", stdout, wantLines)
	}
	docBytes, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Status            string `json:"status"`
		Reason            string `json:"reason"`
		LockfilePublished bool   `json:"lockfile_published"`
		Summary           *struct {
			CriticalTotal      int  `json:"critical_total"`
			PrivateNpmFiltered bool `json:"private_npm_filtered"`
			PrivateNpmOmitted  int  `json:"private_npm_omitted"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(docBytes, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Status != "completed" || doc.Reason != "" || !doc.LockfilePublished || doc.Summary == nil ||
		doc.Summary.CriticalTotal != 2 || !doc.Summary.PrivateNpmFiltered || doc.Summary.PrivateNpmOmitted != 3 {
		t.Fatalf("scan.json = %s", string(docBytes))
	}

	// Missing result degrades to not_completed (no_result) and still writes scan.json; mismatched digest marks lockfile_published=false.
	outMissing := filepath.Join(dir, "scan-missing.json")
	code, stdout, stderr = runWithStdin("", "project-scan-summary", "--out", outMissing, "--result", filepath.Join(dir, "none.json"), "--judged", judged, "--before", digest, "--after", "absent")
	if code != 0 || stderr != "" {
		t.Fatalf("missing result: code %d, stderr %q", code, stderr)
	}
	wantMissing := "safe: project lane: project scan: did not complete (it left no readable result); the project's other ecosystems were not reported\n" +
		"safe: project lane: project scan: the lockfile it read is not the one this command published\n"
	if stdout != wantMissing {
		t.Fatalf("missing stdout:\n%s\nwant:\n%s", stdout, wantMissing)
	}
	missingBytes, err := os.ReadFile(outMissing)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(missingBytes), `"status":"not_completed"`) || !strings.Contains(string(missingBytes), `"reason":"no_result"`) || !strings.Contains(string(missingBytes), `"lockfile_published":false`) {
		t.Fatalf("scan-missing.json = %s", string(missingBytes))
	}

	// Explicit --reason with --lockfile-published
	outReason := filepath.Join(dir, "scan-reason.json")
	code, stdout, stderr = runWithStdin("", "project-scan-summary", "--out", outReason, "--reason", "no_audit", "--lockfile-published", "true")
	if code != 0 || stderr != "" {
		t.Fatalf("reason mode: code %d, stderr %q", code, stderr)
	}
	wantReason := "safe: project lane: project scan: did not complete (the scanner beside safe is not installed); the project's other ecosystems were not reported\n"
	if stdout != wantReason {
		t.Fatalf("reason stdout:\n%s\nwant:\n%s", stdout, wantReason)
	}

	// Refuses symlink as --out target
	target := filepath.Join(dir, "real-target")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	outLink := filepath.Join(dir, "out-link.json")
	if err := os.Symlink(target, outLink); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runWithStdin("", "project-scan-summary", "--out", outLink, "--reason", "failed", "--lockfile-published", "true"); code != 3 {
		t.Fatalf("symlink --out: code %d, want 3", code)
	}
	if got, _ := os.ReadFile(target); string(got) != "keep" {
		t.Fatalf("symlink target was modified: %q", string(got))
	}
}

func TestProjectScanSummaryRenderMode(t *testing.T) {
	valid := `{"status":"completed","reason":"","summary":{"schema_version":1,"critical_total":1,"critical":{"npm":1},"unattributed":0,"coverage_gaps":[],"coverage_other":0,"coverage_unreadable":false},"lockfile_published":true}`
	code, stdout, stderr := runWithStdin(valid, "project-scan-summary", "--render")
	if code != 0 || stderr != "" {
		t.Fatalf("render valid: code %d, stderr %q", code, stderr)
	}
	want := "safe: project lane: project scan: critical findings: npm 1; detail: safe audit repo-audit .\n"
	if stdout != want {
		t.Fatalf("render stdout = %q, want %q", stdout, want)
	}

	hostile := `{"status":"completed","reason":"","summary":{"critical_total":1,"critical":{"npm\u001b":1},"unattributed":0,"coverage_gaps":[],"coverage_other":0,"coverage_unreadable":false},"lockfile_published":true}`
	code, stdout, stderr = runWithStdin(hostile, "project-scan-summary", "--render")
	if code != 3 || stdout != "" || !strings.Contains(stderr, "scan-report:") {
		t.Fatalf("render hostile: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}

	// Usage rejections across modes
	for name, args := range map[string][]string{
		"render with result":  {"project-scan-summary", "--render", "--result", "/tmp/x"},
		"out without source":  {"project-scan-summary", "--out", "/tmp/x", "--lockfile-published", "true"},
		"out with both":       {"project-scan-summary", "--out", "/tmp/x", "--result", "/tmp/r", "--reason", "failed", "--lockfile-published", "true"},
		"out bad reason":      {"project-scan-summary", "--out", "/tmp/x", "--reason", "bogus", "--lockfile-published", "true"},
		"out bad published":   {"project-scan-summary", "--out", "/tmp/x", "--reason", "failed", "--lockfile-published", "yes"},
		"out partial judged":  {"project-scan-summary", "--out", "/tmp/x", "--reason", "failed", "--judged", "/tmp/j"},
		"out mixed pub modes": {"project-scan-summary", "--out", "/tmp/x", "--reason", "failed", "--lockfile-published", "true", "--judged", "/tmp/j", "--before", "a", "--after", "b"},
		"unknown flag":        {"project-scan-summary", "--bogus"},
	} {
		if code, _, _ := runWithStdin("", args...); code != 2 {
			t.Errorf("%s: code %d, want 2", name, code)
		}
	}
}
