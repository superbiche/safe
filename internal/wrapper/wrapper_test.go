package wrapper

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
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

func TestTheHeaderNamesTheToolOfAWholeSecondLine(t *testing.T) {
	const line = "# safe-gate-wrapper v1 tool=mise"
	path := filepath.Join(t.TempDir(), "mise")
	// atLimit ends its second line, or the file, exactly where the reading ends.
	atLimit := strings.Repeat("#", Probe-len(line)-1) + "\n" + line
	for _, tc := range []struct {
		name, text, tool string
		wrapper, ofMise  bool
	}{
		{"canonical", "#!/bin/sh\n" + line + "\nexec x\n", "mise", true, true},
		{"no newline at the end", "#!/bin/sh\n" + line, "mise", true, true},
		{"another version", "#!/bin/sh\n# safe-gate-wrapper v2 tool=mise\n", "mise", true, false},
		{"another tool", "#!/bin/sh\n# safe-gate-wrapper v1 tool=npm\n", "npm", true, false},
		{"first line", line + "\n", "", true, false},
		{"text before", "#!/bin/sh\nx " + line + "\n", "", true, false},
		{"no tool", "#!/bin/sh\n# safe-gate-wrapper v1\n", "", true, false},
		{"text after", "#!/bin/sh\n" + line + " x\n", "mise x", true, false},
		{"whole at the limit", atLimit, "mise", true, true},
		{"cut at the limit", atLimit + "-extra\n", "", true, false},
		{"after a NUL", "#!/bin/sh\n\x00" + line + "\n", "", false, false},
		{"third line", "#!/bin/sh\n\n" + line + "\n", "", false, false},
		{"empty", "", "", false, false},
	} {
		if err := os.WriteFile(path, []byte(tc.text), 0o755); err != nil {
			t.Fatal(err)
		}
		h, err := Read(path)
		if err != nil || h.Wrapper != tc.wrapper || h.Tool != tc.tool || h.Of("mise") != tc.ofMise {
			t.Errorf("%s: %+v %v", tc.name, h, err)
		}
	}
}

func TestAFailedReadIsNotAnAnswer(t *testing.T) {
	dir := t.TempDir()
	pipe, secret, program := dir+"/pipe", dir+"/secret", dir+"/program"
	if err := syscall.Mkfifo(pipe, 0o755); err != nil {
		t.Fatal(err)
	}
	for path, mode := range map[string]os.FileMode{secret: 0o000, program: 0o111} {
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+Marker("go")+"\n"), mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{dir + "/none", program + "/none", dir, pipe} {
		if h, err := Read(path); err == nil {
			t.Errorf("%s: read as %+v", path, h)
		}
		if Is(path) != Foreign || Marked(path, "go") != Foreign {
			t.Errorf("%s: what is no file is no wrapper", path)
		}
	}
	if os.Getuid() == 0 {
		return // root reads everything
	}
	if h, err := Read(secret); err == nil {
		t.Errorf("a file that cannot be read gave %+v", h)
	}
	if h, err := Read(program); err != nil || h.Wrapper {
		t.Errorf("an execute-only program is not a script, so not a wrapper: %+v %v", h, err)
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
