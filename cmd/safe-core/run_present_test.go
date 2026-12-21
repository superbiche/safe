package main

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/runprobe"
)

type reportBuffer struct {
	bytes.Buffer
	closeErr error
	closed   bool
}

func (b *reportBuffer) Close() error { b.closed = true; return b.closeErr }

func TestPresentReport(t *testing.T) {
	for _, tc := range []struct {
		args             string
		code, body, diag string
		valid            bool
	}{
		{"host-allow", "0", "PACKAGE                                  ECO      ADDED        NOTES\nrow\n", "", true},
		{"scripts-allow", "0", "PACKAGE                                  ADDED        SCRIPTS\n", "", true},
		{"block", "0", "PACKAGE                                  ADDED\n", "", true},
		{"one-shot-project", "0", "PROJECT                                                      ADDED                      STATE\n", "", true},
		{"status " + runprobe.Version, "0", "safe run " + runprobe.Version + "\n", "podman not available\n", true},
		{"status " + runprobe.Version, "100", "", "bad config\n", true},
		{"block", "2", "", "missing\n", true},
		{"one-shot-project", "3", "", "untrusted\n", true},
		{"private-registry", "0", "", runInfo + "no private registries\n", true},
		{"private-registry", "1", "followed (peer)\tid\tnpm\turl\tns\n", "CONFLICT: id\n", true},
		{"private-json", "0", "{\"registries\":[],\"conflicts\":[]}\n", "", true},
		{"review 1 1", "1", "{\n\"summary\":{}\n}\n", "digest failed\n", true},
		{"review 0 0", "0", "ENTRY report\n", "", true},
		{"review 0 0", "130", "", "", true},
		{"review 1 0", "1", "", "invalid store\n", true},
		{"review 0 0", "1", "ENTRY report\n", "failure\n", false},
		{"review 1 1", "0", "{\nbad\n}\n", "", false},
		{"private-registry", "1", "local\trow\n", "other\n", false},
		{"private-registry", "0", "", "", false},
		{"private-json", "0", "{\"registries\":[],\"conflicts\":null}\n", "", false},
		{"private-json", "0", "{\"registries\":[],\"conflicts\":[],\"other\":0}\n", "", false},
		{"private-json", "0", "{\"registries\":[],\"registries\":[],\"conflicts\":[]}\n", "", false},
		{"block", "0", "PACKAGE                                  ADDED\npartial", "", false},
		{"block", "1", "PACKAGE                                  ADDED\n", "error\n", false},
		{"block", "3", "", "untrusted\n", false},
		{"status stale", "0", "safe run stale\n", "", false},
		{"host-allow", "0", "PACKAGE                                  ADDED        SCRIPTS\n", "", false},
		{"other", "100", "", "error\n", false},
	} {
		args := strings.Fields(tc.args)
		var in, diag, receipt bytes.Buffer
		var out reportBuffer
		writeToolFields(&in, []string{"run-report/1", args[0], tc.code, tc.body, tc.diag, "end", "rc=0"})
		rc := presentReport(args, &in, &out, &diag, &receipt)
		want := "run-present/1\x00" + args[0] + "\x00" + tc.code + "\x00end\x00"
		if !out.closed || (tc.valid && (rc != 0 || receipt.String() != want || out.String() != tc.body || diag.String() != tc.diag)) || (!tc.valid && (rc != 3 || out.Len()+diag.Len()+receipt.Len() != 0)) {
			t.Errorf("%s %s (%q): rc=%d out=%q diag=%q receipt=%q", tc.args, tc.code, tc.body, rc, out.String(), diag.String(), receipt.String())
		}
	}
}

func TestPresentTransport(t *testing.T) {
	good := "run-report/1\x00block\x000\x00PACKAGE                                  ADDED\n\x00\x00end\x00rc=0\x00end\x00"
	args := []string{"block"}
	for _, bad := range []string{"", good[:len(good)-1], good + "extra\x00", strings.Replace(good, "block", "status", 1), strings.Replace(good, "rc=0", "rc=3", 1), strings.Replace(good, "end", "", 1), strings.Replace(good, "/1", "/2", 1)} {
		var out reportBuffer
		var reply bytes.Buffer
		if rc := presentReport(args, strings.NewReader(bad), &out, &reply, &reply); rc != 3 || !out.closed || out.Len()+reply.Len() != 0 {
			t.Errorf("accepted %q", bad)
		}
	}
	var reply bytes.Buffer
	out := reportBuffer{closeErr: io.ErrClosedPipe}
	if rc := presentReport(args, strings.NewReader(good), &out, io.Discard, &reply); rc != 0 || reply.String() != "run-present/1\x00block\x001\x00end\x00" {
		t.Fatal(rc, reply.String())
	}
	if rc := presentReport(args, strings.NewReader(good), &reportBuffer{}, io.Discard, failedDiscoveryWriter{}); rc != 3 {
		t.Fatal(rc)
	}
}
