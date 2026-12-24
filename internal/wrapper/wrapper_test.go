package wrapper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDetection(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	link := func(name, target string) string {
		path := filepath.Join(dir, name)
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const line = "# safe-gate-wrapper v1 tool=go"
	good := write("good", "#!/bin/sh\n"+line+"\nexec x\n", 0o755)
	for _, tc := range []struct {
		name, path string
		marked, is State
	}{
		{"canonical", good, Ours, Ours},
		{"another tool", write("other", "#!/bin/sh\n# safe-gate-wrapper v1 tool=npm\n", 0o755), Foreign, Ours},
		{"first line", write("first", line+"\nexec x\n", 0o755), Foreign, Ours},
		{"third line", write("third", "#!/bin/sh\necho\n"+line+"\n", 0o755), Foreign, Foreign},
		{"trailing text", write("trail", "#!/bin/sh\n"+line+" x\n", 0o755), Foreign, Ours},
		{"no newline before", write("one", "#!/bin/sh", 0o755), Foreign, Foreign},
		{"after a NUL", write("nul", "\x7fELF\x00\n"+line+"\n", 0o755), Foreign, Foreign},
		{"past the probe", write("far", strings.Repeat("x", Probe)+"\n"+line+"\n", 0o755), Foreign, Foreign},
		{"empty", write("empty", "", 0o755), Foreign, Foreign},
		{"link", link("link", "good"), Foreign, Ours},
		{"dangling link", link("dangling", "none"), Foreign, Foreign},
		{"absent", filepath.Join(dir, "none"), Foreign, Foreign},
		{"directory", dir, Foreign, Foreign},
	} {
		if got := Marked(tc.path, "go"); got != tc.marked {
			t.Errorf("%s: Marked = %v, want %v", tc.name, got, tc.marked)
		}
		if got := Is(tc.path); got != tc.is {
			t.Errorf("%s: Is = %v, want %v", tc.name, got, tc.is)
		}
	}
	if os.Getuid() == 0 {
		return // root reads everything
	}
	if path := write("secret", "#!/bin/sh\n"+line+"\n", 0o000); Marked(path, "go") != Unreadable || Is(path) != Unreadable {
		t.Error("a file that cannot be read was classified")
	}
	if path := write("binary", "#!/bin/sh\n"+line+"\n", 0o111); Marked(path, "go") != Foreign || Is(path) != Foreign {
		t.Error("an execute-only program is not a script, so not a wrapper")
	}
}

func TestRoutesRunner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mise")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+Marker("mise")+"\n__safe_runner_argv0s=(npx bunx)\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if RoutesRunner(path, "npx") != Ours || RoutesRunner(path, "bunx") != Ours || RoutesRunner(path, "uvx") != Foreign || RoutesRunner(path, "bun") != Foreign {
		t.Fatal("wrong routes")
	}
}
