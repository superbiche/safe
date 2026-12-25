//go:build linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/projectlane"
)

func TestProjectReportChecksADocument(t *testing.T) {
	doc, err := projectlane.BuildReportDocument(projectlane.ReportInputs{Now: time.Now().UTC(), SafeVersion: "1.2.3", Verb: "install", Published: "tree",
		Bind: []byte(`{"schema_version":1,"outcome":"published","exit":0}`),
		Report: []byte(`{"schema_version":1,"baseline":{"source":"graph","error":""},"difference":{"added":[],"removed":[],"changed":[],"introduced":[],"dropped":[]},
"advisories":{"fixed":[],"already_present":[],"introduced":[]},"malice":[],"coverage":[],"outcome":{"status":"clear","class":"","exit":0},"adverse":[]}`)})
	if err != nil {
		t.Fatal(err)
	}
	content, err := projectlane.MarshalReportDocument(doc)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	report := write("report.json", string(content))
	edited := write("edited.json", strings.Replace(string(content), `"end":"published"`, `"end":"published!"`, 1))
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(report, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"check", report}, 0},
		{[]string{"check", edited}, 3},
		{[]string{"check", link}, 3},
		{[]string{"check", dir}, 3},
		{[]string{"check", filepath.Join(dir, "missing.json")}, 3},
		{nil, 2}, {[]string{"check"}, 2}, {[]string{"write"}, 2}, {[]string{"check", report, report}, 2},
	} {
		if code, _, stderr := runWithStdin("", append([]string{"project-report"}, tc.args...)...); code != tc.want || (code == 0) != (stderr == "") {
			t.Errorf("%v: exit %d (%q), want %d", tc.args, code, stderr, tc.want)
		}
	}
}

func runWithStdin(stdin string, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, strings.NewReader(stdin), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}
