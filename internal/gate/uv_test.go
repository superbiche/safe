//go:build linux

package gate

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/host"
)

const script = `#!/usr/bin/env python3
# /// script
# requires-python = ">=3.12"
# dependencies = [
#   "requests <3 ; python_version > '3'",
#   "Rich_Text[extra]==1.0",
#   "at @ https://h.example/at.whl ; python_version > '3'",
#   "near @ file:///tmp/near.whl",
#   "own", "local",
# ]
# [tool.uv.sources]
# own = { git = "https://h.example/own", tag = "v1" }
# local = { path = "../local" }
# [[tool.uv.index]]
# url = "https://i.example/simple/"
# ///
import requests
`

const scriptPackages = "requests<3 rich-text[extra]@1.0 https://h.example/at.whl git+https://h.example/own"

func TestThePackagesOfAScriptAreAudited(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		line, audited string
		environ       []string
	}{
		{"uv run tool.py", scriptPackages, nil},
		{"uv run --with a tool.py --with b", "a " + scriptPackages, nil},
		{"uv run -s tool", scriptPackages, nil},
		{"uv run --gui-script tool", scriptPackages, nil},
		{"uv run tool", "", nil},
		{"uv run -m tool.py", "", nil},
		{"uv run python tool.py", "", nil},
		{"uv run missing.py", "", nil},
		{"uv run plain.py", "", nil},
		{"uv --directory sub run ../tool.py", scriptPackages, nil},
		{"uv run sub.py", scriptPackages, []string{"UV_WORKING_DIR=sub"}},
		{"uv run --with-editable ./sub --with-editable sub --with-editable git+https://h.example/x --with ./sub -", "git+https://h.example/x", nil},
		{"uv sync --script tool.py", scriptPackages, nil},
		{"uv pip install -r tool.py a", scriptPackages + " a", nil},
		{"uv tool install a --with-requirements tool.py", scriptPackages + " a", nil},
		// pip does not read uv's settings.
		{"pip install --requirements-from-script tool.py", "requests<3 rich-text[extra]@1.0 https://h.example/at.whl own local", nil},
		{"pip lock --requirements-from-script=tool.py a", "requests<3 rich-text[extra]@1.0 https://h.example/at.whl own local a", nil},
	} {
		m := python(t)
		m.file("work/tool.py", script)
		m.file("work/tool", script)
		m.file("work/sub/sub.py", script)
		m.file("work/plain.py", "print()\n# /// scripts\n# dependencies = ['a']\n# ///\n")
		tool, line, _ := strings.Cut(c.line, " ")
		code, audited, _, _ := m.run(tool, line, c.environ...)
		if code != 0 || strings.Join(audited, " ") != c.audited {
			t.Errorf("%s: %d %q\n%s", c.line, code, audited, m.read("stderr"))
		}
		if strings.HasPrefix(c.audited, scriptPackages) && !strings.Contains(m.read("calls"), "https://i.example/simple") {
			t.Errorf("%s: the script's index is not known: %s", c.line, m.read("calls"))
		}
	}
}

// uv takes the versions of the lockfile while the script names the same thing.
func TestTheLockfileOfAScript(t *testing.T) {
	t.Parallel()
	const lock = "version = 1\n[manifest]\nrequirements = [{ name = \"a\", specifier = \">=1\" }, { name = \"b\", specifier = \"==2\" }]\n" +
		"[[package]]\nname = \"a\"\nversion = \"1.5\"\n[[package]]\nname = \"b\"\nversion = \"2\"\n[[package]]\nname = \"c\"\nversion = \"3\"\n"
	for options, audited := range map[string]string{"": "a@1.5 b>=2 c", "-U ": "a>=1 b>=2 c", "--upgrade-package a ": "a>=1 b>=2 c"} {
		m := python(t)
		m.file("work/tool.py", "# /// script\n# dependencies = ['a >= 1', 'b>=2', 'c']\n# ///\n")
		m.file("work/tool.py.lock", lock)
		if code, got, _, _ := m.run("uv", "run "+options+"tool.py"); code != 0 || strings.Join(got, " ") != audited {
			t.Errorf("%q: %d %q %s", options, code, got, m.read("stderr"))
		}
	}
}

func TestAScriptBlock(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"# /// script\r\n# a = 1\r\n#\r\n# ///\r\nx": "a = 1\n",
		"x\n# /// script\n#a\n# ///\n# b\n# ///\nx":  "a\n\nb",
		"# /// script\n# a\nx\n# ///\n":              "",
		" # /// script\n# a\n# ///\n":                "",
		"# /// script\n# a":                          "",
	} {
		if got, found := scriptBlock(text); got != want || found != (want != "") {
			t.Errorf("%q: %q %v", text, got, found)
		}
	}
}

func TestAScriptThatCannotBeReadIsRefused(t *testing.T) {
	t.Parallel()
	for line, why := range map[string]string{
		"uv run https://h.example/x.py":                       "the script is at an address",
		"uv run --script HTTPS://h.example/x":                 "the script is at an address",
		"uv sync --script https://h.example/x.py":             "the script is at an address",
		"pip install --requirements-from-script https://h/x":  "the script is at an address",
		"uv run -s /dev/stdin":                                "no regular file",
		"uv run broken.py":                                    "no valid TOML",
		"uv run numbers.py":                                   "no valid TOML",
		"uv pip install --requirement=broken.py":              "no valid TOML",
		"uv tool run --with-requirements=broken.py something": "packages named by --with-requirements",
	} {
		m := python(t)
		m.file("work/broken.py", "# /// script\n# dependencies = [\n# ///\n")
		m.file("work/numbers.py", "# /// script\n# dependencies = [1]\n# ///\n")
		tool, rest, _ := strings.Cut(line, " ")
		code, _, _, _ := m.run(tool, rest)
		if said := m.read("stderr"); code != host.Policy || !strings.Contains(said, why) || strings.Count(said, "\n") != 1 || m.read("calls") != "" {
			t.Errorf("%s: %d %s", line, code, said)
		}
	}
}

// uv reads the script after the gate did.
func TestAScriptOnStandardInput(t *testing.T) {
	t.Parallel()
	m := python(t)
	m.file("status", "0\n0\n0\n0\n0\n")
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		io.WriteString(write, script)
		write.Close()
	}()
	g := newGate(m.root).In(m.root+"/work", nil)
	null, _ := os.Open(os.DevNull)
	g.Host.Stdin, g.Host.Stdout, g.Host.Stderr = read, null, null
	code := g.Dispatch("uv", []string{"run", "-", "word"})
	left, _ := io.ReadAll(read)
	if code != 0 || string(left) != script || strings.Count(m.read("calls"), "package-audit ") != 4 {
		t.Errorf("%d %q\n%s", code, left, m.read("calls"))
	}
}

func TestAnUpgradeOfAToolIsAudited(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		line, audited string
		environ       []string
	}{
		{"tool upgrade a", "a b>=2", nil},
		{"tool upgrade A==3", "A@3 b>=2", nil},
		{"tool upgrade a@3 -p 3.12", "a@3 b>=2", nil},
		{"tool upgrade pinned mine", "", nil},
		{"tool upgrade absent", "absent", nil},
		{"tool upgrade ours", "git+https://h.example/ours", nil},
		{"tool upgrade --all", "a b>=2 git+https://h.example/ours", nil},
		{"tool upgrade --all", "", []string{"UV_TOOL_DIR=/nowhere"}},
		{"tool upgrade a", "a b>=2", []string{"HOME=/nowhere", "XDG_DATA_HOME=ROOT/home/.local/share"}},
	} {
		m := python(t)
		for name, requirements := range map[string]string{
			"a":      `{ name = "a" }, { name = "b", specifier = ">=2" }, { name = "c", specifier = "==1.0" }`,
			"pinned": `{ name = "pinned", specifier = "==1.0" }`,
			"mine":   `{ name = "mine", editable = "/src/mine" }`,
			"ours":   `{ name = "ours", git = "https://h.example/ours" }`,
		} {
			m.file("home/.local/share/uv/tools/"+name+"/uv-receipt.toml", "[tool]\nrequirements = ["+requirements+"]\nentrypoints = []\n")
		}
		m.file("home/.local/share/uv/tools/.lock", "")
		environ := []string{"HOME=" + m.root + "/home"}
		for _, entry := range c.environ {
			environ = append(environ, strings.ReplaceAll(entry, "ROOT", m.root))
		}
		code, audited, _, _ := m.run("uv", c.line, environ...)
		if code != 0 || strings.Join(audited, " ") != c.audited {
			t.Errorf("%s: %d %q\n%s", c.line, code, audited, m.read("stderr"))
		}
	}
	m := python(t)
	m.file("home/.local/share/uv/tools/a/uv-receipt.toml", "[tool]\nrequirements = [\"a\"]\n")
	if code, _, _, _ := m.run("uv", "tool upgrade a", "HOME="+m.root+"/home"); code != host.Policy || !strings.Contains(m.read("stderr"), "could not be read") {
		t.Error(code, m.read("stderr"))
	}
}

// pip and uv take packages, files and the project from the environment too.
func TestAPythonInstallReadsItsEnvironment(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ line, environ, audited, files string }{
		{"pip install a", "PIP_REQUIREMENT=req.txt deps/dev.txt", "a", "req.txt|deps/dev.txt"},
		{"pip install -r req.txt", "PIP_Constraint=deps/dev.txt", "", "deps/dev.txt|req.txt"},
		{"pip install", "PIP_REQUIREMENTS_FROM_SCRIPT=tool.py", "s", "-"},
		{"pip install", "PIP_EDITABLE=.", "", ""},
		{"pip list", "PIP_REQUIREMENT=req.txt", "", "-"},
		{"pip install a", "PIP_NO_DEPS=1", "a", "-"},
		{"uv pip install -r req.txt", "UV_CONSTRAINT=deps/dev.txt sub/only.txt", "", "deps/dev.txt|sub/only.txt|req.txt"},
		{"uv pip install -r req.txt -c deps/dev.txt", "UV_CONSTRAINT=sub/only.txt", "", "req.txt|deps/dev.txt"},
		{"uv pip install -r req.txt --overrides=deps/dev.txt", "UV_OVERRIDE=sub/only.txt", "", "req.txt|deps/dev.txt"},
		{"uv add a", "UV_OVERRIDE=sub/only.txt", "a", "-"},
		{"uv pip install -r only.txt", "UV_WORKING_DIR=sub", "", "only.txt"},
		{"uv --directory deps pip install -r dev.txt", "UV_WORKING_DIR=sub", "", "dev.txt"},
	} {
		m := python(t)
		m.file("work/tool.py", "# /// script\n# dependencies = ['s']\n# ///\n")
		tool, line, _ := strings.Cut(c.line, " ")
		code, audited, scanned, _ := m.run(tool, line, c.environ)
		files := "-"
		if scanned {
			files = m.scannedFiles()
		}
		if code != 0 || strings.Join(audited, " ") != c.audited || files != c.files {
			t.Errorf("%s with %s: %d %q scanned %q\n%s", c.line, c.environ, code, audited, files, m.read("stderr"))
		}
	}
	m := python(t)
	m.file("work/sub/pyproject.toml", "")
	for _, line := range []string{"sync", "add a"} {
		if code, _, scanned, _ := m.run("uv", line, "UV_PROJECT=sub"); code != 0 || !scanned {
			t.Errorf("%s: %d %v", line, code, scanned)
		}
	}
}

func TestPipCommandsThatFetchWithoutInstalling(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ line, audited, files string }{
		{"download a==1.0 -d out", "a@1.0", "-"},
		{"download --dest out a", "a", "-"},
		{"wheel -w out a --no-verify", "a", "-"},
		{"wheel -r req.txt", "", "req.txt"},
		{"lock -o - a", "a", "-"},
		{"-q download -r req.txt a", "a", "req.txt"},
		{"index versions a", "", "-"},
	} {
		m := python(t)
		code, audited, scanned, _ := m.run("pip", c.line)
		files := "-"
		if scanned {
			files = m.scannedFiles()
		}
		if code != 0 || strings.Join(audited, " ") != c.audited || files != c.files {
			t.Errorf("%s: %d %q %q\n%s", c.line, code, audited, files, m.read("stderr"))
		}
	}
}
