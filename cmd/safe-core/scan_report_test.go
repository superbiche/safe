package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestScanReportPipeline(t *testing.T) {
	dir := t.TempDir()
	write := func(name, value string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	report, summary := filepath.Join(dir, "snapshot"), filepath.Join(dir, "summary")
	sbom := write("inventory", `{"components":[]}`)
	osv := write("osv", `{"results":[]}`)
	grype := write("grype", `{"matches":[]}`)
	audits := write("audits", `[{"scanner":"npm-audit","root":".","status":"ok","critical":0,"total":0},{"scanner":"composer-audit","root":"php","status":"ok","critical":1,"total":1}]`)
	previous := write("yesterday-scan.json", "{}")
	args := []string{"scan-report", "build", "--date", "today", "--timestamp", "now", "--machine", "host", "--target", ".", "--strategy", "local-direct", "--mode", "deps", "--published-sbom", "inventory", "--sbom", sbom, "--osv", osv, "--grype", grype, "--audits", audits, "--npm-lock", "--private-omitted", "2", "--private-filtered", "--previous-sbom", sbom, "--previous-report", previous, "--out", report, "--summary", summary, "--display", "published"}
	invoke := func(want int, args ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		if rc := run(args, nil, &out, &diag); rc != want {
			t.Fatalf("%v returned %d, want %d: %s", args, rc, want, diag.String())
		}
		if want != 0 && out.Len() != 0 {
			t.Fatal("failure with output", out.String())
		}
		return out.String()
	}
	invoke(2, "scan-report", "build")
	if got := invoke(0, args...); got != "" {
		t.Fatal(got)
	}
	rendered := invoke(0, "scan-report", "render", "--result", report, "--display", "published")
	fresh, err := os.ReadFile(summary)
	if err != nil || rendered != string(fresh) || !strings.Contains(rendered, "Private npm filter: 2") || !strings.Contains(rendered, "DELTA vs last scan (yesterday)") || !strings.Contains(rendered, "Details: published") {
		t.Fatal(err, rendered)
	}
	for _, test := range []struct {
		mode   []string
		prefix string
	}{
		{[]string{"--preflight", "yarn"}, "preflight|npm|0|1|composer|ok"},
		{[]string{"--projected"}, "projected|0|1|0|"},
		{[]string{"--audit"}, "audit|WARN|1|"},
	} {
		got := invoke(0, append([]string{"project-scan-verdict", "--result", report}, test.mode...)...)
		if !strings.HasPrefix(got, test.prefix) {
			t.Errorf("%v returned %q", test.mode, got)
		}
	}
	invoke(3, args...) // Never overwrite an existing snapshot.
	for _, name := range []string{report, summary} {
		info, err := os.Stat(name)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal(info, err)
		}
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	write("osv", `{"partial":"incomplete"}`)
	if got := invoke(0, args...); got != "osv-scanner partial (incomplete)" {
		t.Fatal(got)
	}
}

func TestScanReportFiles(t *testing.T) {
	dir := t.TempDir()
	link, fifo := filepath.Join(dir, "link"), filepath.Join(dir, "fifo")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{fifo, dir, link, filepath.Join(dir, "absent")} {
		if _, err := readReportFile(path); err == nil {
			t.Error(path)
		}
		if rc := run([]string{"scan-report", "render", "--result", path, "--display", "result"}, nil, io.Discard, io.Discard); rc != 3 {
			t.Fatal(path, rc)
		}
	}
	path := filepath.Join(dir, "partial")
	if err := writeReportFile(path, func(w io.Writer) error { io.WriteString(w, "{"); return io.ErrShortWrite }); err == nil {
		t.Fatal("write succeeded")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("partial output retained", err)
	}
}
