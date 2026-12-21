package main

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/runprobe"
)

func TestRunInfo(t *testing.T) {
	old := loadRoots
	t.Cleanup(func() { loadRoots = old })
	loadRoots = func() (roots.Roots, error) {
		t.Fatal("looked up stores for a static answer")
		return roots.Roots{}, nil
	}
	for _, alias := range []string{"version", "-v", "--version"} {
		for _, prefix := range [][]string{nil, {"--no-init"}} {
			if got, _ := nativeList(t, 0, append(prefix, alias)...); got != "safe run "+runprobe.Version+"\n" {
				t.Fatalf("%s: %q", alias, got)
			}
		}
	}
	for _, args := range [][]string{{"--runner-name", "npx", "-v"}, {"--version", "extra"}, {"--strict", "-v"}, {"--", "--version"}} {
		nativeList(t, 2, args...)
	}
	if rc := nativeRun([]string{"version"}, failedDiscoveryWriter{}, io.Discard); rc != 1 {
		t.Fatal(rc)
	}
	for _, tc := range []struct {
		entry, input, kind, startup, prefix, action, flags, code, body string
	}{
		{"safe-run", "version\x00private-marker\x00", "npm", "init", "0", "version", "0", "0", runnerVersionLine},
		{"safe-run", "--no-init\x00--runner-name\x00bunx\x00--no\x00-v\x00", "bun", "skip", "3", "version", "1", "0", runnerVersionLine},
		{"safe-run", "", "npm", "init", "0", "help", "0", "0", runcli.Help},
		{"uvx", "-s\x00--help\x00private-marker\x00", "uv", "init", "0", "help", "1", "0", runcli.Help},
		{"npx", "-q\x00--\x00", "npm", "init", "0", "missing", "2", "1", runcli.Help},
		{"safe-pipx-run", "", "pipx", "init", "0", "missing", "0", "1", runcli.Help},
	} {
		for _, mode := range []string{"--info", "--trust"} {
			body := "info/1:" + runprobe.Version
			if mode == "--trust" {
				body = runcli.Help
				if tc.action == "version" {
					body = ""
				}
			}
			want := strings.Join([]string{tc.kind, tc.startup, tc.prefix, tc.action, tc.flags, body, "end", ""}, "\x00")
			var frame bytes.Buffer
			rc := runDispatch([]string{mode, tc.entry}, strings.NewReader(tc.input+"end\x00"), &frame)
			if rc != 0 || frame.String() != want {
				t.Fatalf("%s %s: rc=%d frame=%q", tc.entry, mode, rc, frame.String())
			}
		}
		var out reportBuffer
		var receipt bytes.Buffer
		want := "run-present/1\x00" + tc.action + "\x00" + tc.code + "\x00end\x00"
		if rc := presentInfo(tc.action, &out, &receipt); rc != 0 || !out.closed || out.String() != tc.body || receipt.String() != want {
			t.Fatalf("%s: rc=%d receipt=%q out=%q", tc.action, rc, receipt.String(), out.String())
		}
	}
}

func TestRunInfoFailure(t *testing.T) {
	for _, input := range []string{"version\x00", "--\x00--version\x00end\x00", "status\x00end\x00", "pkg\x00--help\x00end\x00"} {
		var frame bytes.Buffer
		if rc := runDispatch([]string{"--info", "safe-run"}, strings.NewReader(input), &frame); rc != 3 || frame.Len() != 0 {
			t.Fatal(input, rc, frame.String())
		}
	}
	var out reportBuffer
	var receipt bytes.Buffer
	if rc := presentInfo("status", &out, &receipt); rc != 3 || !out.closed || out.Len()+receipt.Len() != 0 {
		t.Fatal(rc)
	}
	out = reportBuffer{closeErr: io.ErrClosedPipe}
	if rc := presentInfo("version", &out, &receipt); rc != 0 || receipt.String() != "run-present/1\x00version\x001\x00end\x00" {
		t.Fatal(rc, receipt.String())
	}
	if rc := presentInfo("help", &reportBuffer{}, failedDiscoveryWriter{}); rc != 3 {
		t.Fatal(rc)
	}
}
