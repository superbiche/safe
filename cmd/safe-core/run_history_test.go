package main

import (
	"os"
	"strings"
	"testing"
)

func TestRunHistory(t *testing.T) {
	dir := t.TempDir()
	file := dir + "/log"
	if err := os.WriteFile(file, []byte("1970-01-01T00:00:00Z BLOCKED"), 0600); err != nil {
		t.Fatal(err)
	}
	status := []string{"status", "v", dir, file, dir + "/review"}
	runners := "npx|unreadable|a|bunx|relative||uvx|missing||end|"
	for _, tc := range []struct {
		args []string
		in   string
		rc   int
		want string
	}{
		{nil, "", 2, ""},
		{[]string{"since"}, "08w|end|", 0, "date|8 weeks ago|end|"},
		{[]string{"since"}, "2-1w|end|", 0, "invalid||end|"},
		{[]string{"since"}, "24h|end", 3, ""},
		{[]string{"audit", "relative", "0", ""}, "", 2, ""},
		{[]string{"audit", file, "2", ""}, "", 2, ""},
		{[]string{"audit", file, "1", "bad"}, "", 2, ""},
		{[]string{"audit", dir, "1", ""}, "", 3, ""},
		{[]string{"audit", file, "1", "1"}, "", 0, "audit|"},
		{[]string{"audit", file, "1", "0"}, "", 0, "audit|1970-01-01T00:00:00Z BLOCKED\n"},
		{status, "absent|" + runners, 0, "status|"},
		{status, "podman|version|" + strings.Repeat("x|1|", 7) + runners, 0, "status|"},
		{status, "podman|version|" + strings.Repeat("x|1|", 6) + runners, 3, ""},
		{status, "absent|" + strings.Replace(runners, "npx", "bunx", 1), 3, ""},
		{status, "absent|" + strings.Replace(runners, "relative||", "relative|x|", 1), 3, ""},
		{status, "absent|" + runners + "end|", 3, ""},
	} {
		var out strings.Builder
		rc := runHistory(tc.args, strings.NewReader(strings.ReplaceAll(tc.in, "|", "\x00")), &out)
		got := strings.ReplaceAll(out.String(), "\x00", "|")
		if tc.want == "status|" && strings.HasPrefix(got, "status|safe run v\n") && strings.HasSuffix(got, "\n|end|") {
			got = "status|"
		}
		if rc != tc.rc || got != tc.want {
			t.Errorf("%v %q: rc=%d %q", tc.args, tc.in, rc, got)
		}
	}
	if runHistory([]string{"audit", file, "0", ""}, nil, failedDiscoveryWriter{}) != 3 {
		t.Fatal("lost write error")
	}
}

func TestRunList(t *testing.T) {
	useRoots(t, t.TempDir())
	file := t.TempDir() + "/absent\n"
	for _, tc := range []struct {
		kind, data string
		rc         int
		want       string
	}{
		{"unknown", file + "\x00end\x00", 2, ""},
		{"one-shot-project", "end\x00", 0, "list:one-shot-project\x00PROJECT "},
		{"one-shot-project", file + "\x00end\x00", 3, ""},
		{"block", "relative\x00end\x00", 3, ""},
		{"block", file + "\x00end", 3, ""},
		{"block", file + "\x00extra\x00end\x00", 3, ""},
		{"block", file + "\x00end\x00", 0, "missing:block\x00\x00end\x00"},
		{"host-allow", file + "\x00end\x00", 0, "list:host-allow\x00PACKAGE "},
		{"scripts-allow", t.TempDir() + "\x00end\x00", 0, "unreadable:scripts-allow\x00\x00end\x00"},
	} {
		var out strings.Builder
		rc := runHistory([]string{"list", tc.kind}, strings.NewReader(tc.data), &out)
		if rc != tc.rc || !strings.HasPrefix(out.String(), tc.want) || (rc != 0 && out.Len() != 0) {
			t.Fatalf("%s got %d %q", tc.kind, rc, out.String())
		}
	}
}

func TestRunHistoryFollow(t *testing.T) {
	for _, tc := range []struct {
		kind, input string
		rc          int
		want        string
	}{
		{"host-allow", "current|end|", 0, "follow:host-allow:0|follow: already at the current generation (1 files)|end|"},
		{"private-registry", "applied|end|", 0, "follow:private-registry:0||end|"},
		{"private-registry", "failed|end|", 0, "follow:private-registry:1||end|"},
		{"host-allow", "unknown|end|", 3, ""}, {"host-allow", "current|end", 3, ""},
		{"other", "applied|end|", 2, ""}, {"host-allow", "end|", 3, ""},
	} {
		var out strings.Builder
		in := strings.NewReader(strings.ReplaceAll(tc.input, "|", "\x00"))
		if code := runHistory([]string{"follow", tc.kind}, in, &out); code != tc.rc || out.String() != strings.ReplaceAll(tc.want, "|", "\x00") {
			t.Fatalf("%v: %d %q", tc, code, out.String())
		}
	}
	if runHistory([]string{"follow", "host-allow"}, strings.NewReader("stale\x00end\x00"), failedDiscoveryWriter{}) != 3 {
		t.Fatal("write error")
	}
}
