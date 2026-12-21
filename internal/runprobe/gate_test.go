package runprobe

import (
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/runcli"
)

func TestGateTarget(t *testing.T) {
	d := t.TempDir()
	t.Chdir(d)
	const marker = "# safe-gate-wrapper v1 tool=npm"
	const body = "#!/bin/sh\n" + marker + "\n"
	self := d + "/safe-run"
	write(t, self, "#!/bin/sh\n")
	write(t, d+"/npm", body)
	write(t, d+"/last/npm", body)
	link := func(from, to string) {
		t.Helper()
		if err := os.Symlink(from, to); err != nil {
			t.Fatal(err)
		}
	}
	check := func(tool, path, want, reason string) {
		t.Helper()
		got, status := GateTarget(tool, path, self)
		if got != want || status != reason {
			t.Errorf("%q on %q: got %q %q, want %q %q", tool, path, got, status, want, reason)
		}
	}
	for _, name := range strings.Fields(runcli.GateTools) {
		write(t, d+"/tools/"+name, "#!/bin/sh\n# safe-gate-wrapper v1 tool="+name+"\n")
		check(name, "tools/", "tools/"+name, "GATE_DELEGATION")
	}
	for _, name := range []string{"", "NPM", "npm@1.2.3", "./npm", "../npm", "npx", "npm pnpm"} {
		check(name, d, "", "GATE_TARGET_NOT_BOUND")
	}
	check("npm", "", "", "GATE_TARGET_NOT_BOUND")
	for _, path := range []string{":last", "missing::last", "missing:"} {
		check("npm", path, "./npm", "GATE_DELEGATION")
	}
	cut := strings.Repeat("x", wrapperHeaderLimit-1-len(marker)) + "\n" + marker + "x\n"
	for _, bad := range []string{"", cut, marker + "\n", "#!/bin/sh\n" + marker + "x\n", "#!/bin/sh\n" + marker + "\r\n",
		"#!/bin/sh\n# safe-gate-wrapper v1 tool=mise\n", "#!/bin/sh\n\n" + marker, "x\x00\n" + marker, strings.Repeat("x", 4096) + "\n" + marker} {
		write(t, d+"/first/npm", bad)
		check("npm", "first:last", "", "GATE_TARGET_NOT_BOUND")
	}
	if err := os.Chmod("first/npm", 0600); err != nil {
		t.Fatal(err)
	}
	check("npm", "first:last", "last/npm", "GATE_DELEGATION")
	if err := os.Remove("first/npm"); err != nil {
		t.Fatal(err)
	}
	link("../safe-run", "first/npm")
	check("npm", "first:last", "first/npm", "GATE_TARGET_SELF")
	link("last", "alias")
	check("npm", "alias", "alias/npm", "GATE_DELEGATION")
	write(t, "real/child/file", "")
	write(t, "real/npm", "not a wrapper")
	link("real/child", "dir")
	check("npm", "dir/..:last", "", "GATE_TARGET_NOT_BOUND")
}
