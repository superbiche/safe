package main

import (
	"io"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/roots"
)

func TestOperatorRefusal(t *testing.T) {
	old := loadRoots
	t.Cleanup(func() { loadRoots = old })
	loadRoots = func() (roots.Roots, error) {
		t.Fatal("operator refusal looked up roots")
		return roots.Roots{}, nil
	}
	fp := strings.Repeat("a", 40)
	for _, tc := range []struct{ key, operand, command, suffix string }{
		{"host-allow:add", "@org/pkg@1.2.3", "host-allow add", " @org/pkg@1.2.3"},
		{"host-allow:update", "pkg@2.0.0", "host-allow update", " pkg@2.0.0"},
		{"scripts-allow:add", "example@1.0.0", "scripts-allow add", " example@1.0.0"},
		{"host-allow:follow-signer add", fp, "host-allow follow-signer add", " " + strings.ToUpper(fp)},
		{"host-allow:follow-signer remove", fp, "host-allow follow-signer remove", " " + strings.ToUpper(fp)},
		{"host-allow:export --sign", "", "host-allow export --sign", ""},
		{"private-registry:export --sign", "", "private-registry export --sign", ""},
		{"private-registry:add", "corp", "private-registry add corp ...", ""},
		{"private-registry:remove", "end", "private-registry remove end", ""},
		{"private-registry:forget-origin", "peer", "private-registry forget-origin peer", ""},
	} {
		reason := "operator:" + tc.key
		// The context label never grants authority, even with an agent on a terminal.
		for _, label := range []string{"interactive", "non-tty"} {
			var out, diag strings.Builder
			in := strings.NewReader(label + "\x00" + tc.operand + "\x00end\x00")
			rc := runRefuse([]string{"npm", reason}, in, &out, &diag)
			want := runError + "BLOCKED: " + tc.command + " requires an interactive operator terminal\n" +
				runError + "  ask the operator to run: safe run " + tc.command + tc.suffix + "\n" +
				runError + "  agent contract: safe explain\n"
			if rc != 0 || diag.String() != want || out.String() != "run-refusal/1\x00npm\x00"+reason+"\x00102\x00end\x00" {
				t.Errorf("%s: %d %q %q", reason, rc, out.String(), diag.String())
			}
		}
	}
}

func TestOperatorRefusalInvalid(t *testing.T) {
	for _, tc := range []struct{ kind, key, input string }{
		{"bun", "host-allow:add", "pkg@1.2.3\x00"},
		{"npm", "host-allow:add", ""},
		{"npm", "host-allow:add", "\x00"},
		{"npm", "host-allow:remove", "pkg\x00"},
		{"npm", "host-allow:follow-signer add", "short\x00"},
		{"npm", "private-registry:add", "--origin\x00"},
		{"npm", "private-registry:add", "id\x00private-marker\x00"},
		{"npm", "private-registry:export --sign", "private-marker\x00"},
		{"npm", "scripts-allow:unknown", "private-marker\x00"},
	} {
		var out, diag strings.Builder
		in := strings.NewReader("non-tty\x00" + tc.input + "end\x00")
		if rc := runRefuse([]string{tc.kind, "operator:" + tc.key}, in, &out, &diag); rc != 3 || out.Len() != 0 || diag.Len() != 0 {
			t.Errorf("%s: %d %q %q", tc.key, rc, out.String(), diag.String())
		}
	}
	var out strings.Builder
	errOut := io.MultiWriter(&out, operatorWriteError{})
	if rc := runRefuse([]string{"npm", "operator:host-allow:add"}, strings.NewReader("non-tty\x00pkg@1.2.3\x00end\x00"), &out, errOut); rc != 3 || strings.Contains(out.String(), "run-refusal/1") {
		t.Errorf("confirmed failed diagnostic: %d %q", rc, out.String())
	}
}

type operatorWriteError struct{}

func (operatorWriteError) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
