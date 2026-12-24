package gate

import (
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/superbiche/safe/internal/host"
)

// python is a machine whose working directory holds requirement files.
func python(t *testing.T) *machine {
	m := newMachine(t)
	for _, name := range []string{"req.txt", "deps/dev.txt", "sub/only.txt", "-dash.txt", "two words.txt", "deps/x.whl"} {
		m.file("work/"+name, "")
	}
	return m
}

// scannedFiles are the requirement files the scan got.
func (m *machine) scannedFiles() string {
	var files []string
	for _, call := range strings.Split(m.read("calls"), "\n") {
		if strings.HasPrefix(call, "repo-audit ") {
			parts := strings.Split(call, " --pip-requirement ")
			for _, file := range parts[1:] {
				file, _, _ = strings.Cut(file, " --")
				files = append(files, file)
			}
		}
	}
	return strings.Join(files, "|")
}

func TestAPythonInstallIsReadAsItsToolReadsIt(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ line, audited, files string }{
		{"pip install a==1.0 b", "a@1.0 b", "-"},
		{"pip3 install a", "a", "-"},
		{"pip install -U -q a", "a", "-"},
		{"pip install -r req.txt a", "a", "req.txt"},
		{"pip install -qrreq.txt --constraint=deps/dev.txt", "", "req.txt|deps/dev.txt"},
		{"pip -q install -r req.txt", "", "req.txt"},
		// A constraint alone installs nothing.
		{"pip install -c req.txt a", "a", "-"},
		{"pip install --cons req.txt a", "a", "-"},
		{"pip install --no-bin :all: a", "a", "-"},
		{"pip install --unknown=1 a", "a", "-"},
		{"pip install --unknown a", "a", "-"},
		{"pip install -r missing.txt", "", ""},
		{"pip install -e . a", "a", ""},
		{"pip install --edi=./sub", "", ""},
		{"pip install --group dev", "", ""},
		{"pip install --group pyproject.toml:dev", "", ""},
		{"pip install . a", "a", "-"},
		{"pip install .[extra]", "", "-"},
		{"pip install deps/x.whl -- a", "a", "-"},
		{"pip install git+https://h.example/x", "", "-"},
		{"pip install", "", "-"},
		{"pip download -r req.txt", "", "-"},

		{"uv pip install a -r=req.txt", "a", "req.txt"},
		{"uv pip --quiet install a", "a", "-"},
		{"uv --quiet pip -v install a", "a", "-"},
		{"uv --directory sub pip install -r only.txt", "", "only.txt"},
		{"uv pip --directory missing install a", "", "-"},
		{"uv pip install --system --python 3.12 a", "a", "-"},
		{"uv pip sync req.txt --strict deps/dev.txt -c -dash.txt", "", "req.txt|deps/dev.txt|./-dash.txt"},
		{"uv pip sync -- -dash.txt", "", "./-dash.txt"},
		{"uv pip compile req.txt", "", "-"},
		{"uv pip", "", "-"},

		{"uv add a -r req.txt --dev -m b", "a", "req.txt"},
		{"uv add --editable a --no-binary b", "a b", "-"},
		{"uv add --group pyproject.toml:lint a", "a", "-"},
		{"uv remove a", "", "-"},

		{"uv tool install a", "a", "-"},
		{"uv tool install -e a", "a", "-"},
		{"uv tool install -e sub", "", ""},
		{"uv tool install -e . --with a", "a", ""},
		{"uv tool install --from a==1.0 tool", "a@1.0", "-"},
		{"uv tool install --from a tool==2", "a tool@2", "-"},
		{"uv tool install x --with=a,b[c,d]>=1,<2,e -wf", "a b[c,d]>=1,<2 e f x", "-"},
		{"uv tool install x --with-editable a,./sub --with-executables-from b", "b x a", ""},
		{"uv tool install x --with-requirements ,req.txt,,deps/dev.txt,", "x", "req.txt|deps/dev.txt"},
		{"uv tool install git+https://h.example/x", "git+https://h.example/x", "-"},
		{"uv tool list", "", "-"},

		{"uv run --with a,b --python 3.12 -w c==1 program --with d", "a b c@1", "-"},
		{"uv run program --with a", "", "-"},
		{"uv run -- program --with a", "", "-"},
		{"uv tool run --from a tool --from b", "a", "-"},
		{"uv tool -q run --with b a --with c", "b a", "-"},
	} {
		m := python(t)
		tool, line, _ := strings.Cut(c.line, " ")
		code, audited, scanned, _ := m.run(tool, line)
		files := "-"
		if scanned {
			files = m.scannedFiles()
		}
		if code != 0 || strings.Join(audited, " ") != c.audited || files != c.files {
			t.Errorf("%s: %d audited %q scanned %q\n%s", c.line, code, audited, files, m.read("stderr"))
		}
	}
}

func TestAPythonInstallThatCannotBeReadIsRefused(t *testing.T) {
	t.Parallel()
	for line, why := range map[string]string{
		"pip install --req req.txt":                      "can stand for: --require-hashes --require-virtualenv --requirement --requirements-from-script",
		"uv pip install --requir=req.txt":                "can stand for: --require-hashes --requirement",
		"uv add --req req.txt":                           "abbreviated option",
		"pip install -qZ a":                              "unrecognized short option '-Z'",
		"pip install --unknown -r req.txt":               "cannot tell whether unrecognized option '--unknown' takes",
		"pip install -- --req":                           "starts with a dash",
		"pip install --requirements-from-script=tool.py": "the packages a script declares",
		"uv pip install --group=sub/pyproject.toml:dev":  "another project's pyproject.toml",
		"pip install -r https://user:secret@h.example/r": "is remote and cannot be audited",
		"uv add -r -":                                    "standard input, a pipe or not a file",
		"uv pip sync req.txt /dev/stdin":                 "standard input, a pipe or not a file",
		"pip install -r /proc/self/fd/0":                 "standard input, a pipe or not a file",
		"pip install -r pipe":                            "standard input, a pipe or not a file",
		"uv tool install a --with-requirements sub":      "standard input, a pipe or not a file",
		"uv pip --unknown install a":                     "cannot find the subcommand past unrecognized flag '--unknown'",
		"uv run --with-requirements=req.txt program":     "packages named by --with-requirements inline",
		"uv run --unknown --with a program":              "unrecognized option '--unknown'",
	} {
		m := python(t)
		syscall.Mkfifo(m.root+"/work/pipe", 0o600)
		tool, rest, _ := strings.Cut(line, " ")
		code, _, _, _ := m.run(tool, rest)
		said := m.read("stderr")
		if code != host.Policy || !strings.Contains(said, why) || strings.Count(said, "\n") != 1 || strings.Contains(said, "secret") || m.read("calls") != "" {
			t.Errorf("%s: %d %s", line, code, said)
		}
	}
}

func TestAWordWithALineBreakIsRefused(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"pip", "install", "a\nb"}, {"pip", "install", "-qrreq.txt\nx"}, {"uv", "tool", "install", "a", "--with", "a,b\r"},
		{"uv", "run", "--with", "a\n==2", "program"}, {"uv", "tool", "run", "a\n@2"}, {"uv", "add", "a", "-c", "x\n"},
		{"pnpm", "add", "a", "b\nc"}, {"bun", "x", "a\nb"},
	} {
		m := python(t)
		if code, _, _, _ := m.runWords(args[0], args[1:]); code != host.Policy || !strings.Contains(m.read("stderr"), "holds a line break") || m.read("calls") != "" {
			t.Errorf("%q: %d %s", args, code, m.read("stderr"))
		}
	}
	m := python(t)
	if code, _, _, _ := m.runWords("uv", []string{"run", "--with", "a", "program", "two\nlines"}); code != 0 {
		t.Error(m.read("stderr"))
	}
}

// Until 0.12 uv reads "a b" as two constraint files, later as one.
func TestAConstraintFileWithASpace(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ version, value, files string }{
		{"uv 0.12.9 (abc 2026-01-01)", "deps/dev.txt  sub/only.txt", "deps/dev.txt|sub/only.txt"},
		{"uv 0.12.9", "two words.txt", ""},
		{"uv 0.13.0", "two words.txt", "two words.txt"},
		{"uv 0.13.0", "deps/dev.txt sub/only.txt", ""},
		{"uv 0.13.0", "sub /dev/stdin", ""},
		{"uv 1.0.0", "two words.txt", "two words.txt"},
		{"unknown", "two words.txt", "two words.txt"},
		{"unknown", "deps/dev.txt sub/only.txt", "deps/dev.txt|sub/only.txt"},
	} {
		m := python(t)
		m.program("tools/uv", "#!/bin/sh\necho '"+c.version+"'\n")
		code, _, _, _ := m.runWords("uv", []string{"pip", "sync", "req.txt", "-c", c.value}, "PATH="+m.root+"/tools:/usr/bin:/bin")
		if files := strings.TrimPrefix(strings.TrimPrefix(m.scannedFiles(), "req.txt"), "|"); code != 0 || files != c.files {
			t.Errorf("%s, %q: %d %q %s", c.version, c.value, code, files, m.read("stderr"))
		}
	}
	m := python(t)
	if m.runWords("pip", []string{"install", "-r", "two words.txt"}); m.scannedFiles() != "two words.txt" {
		t.Error(m.read("calls"))
	}
}

func TestUvAddScansTheProjectItChanges(t *testing.T) {
	t.Parallel()
	m := python(t)
	m.file("work/sub/pyproject.toml", "")
	if _, _, scanned, _ := m.run("uv", "add a"); scanned {
		t.Error("there is no project here")
	}
	if _, _, _, _ = m.run("uv", "add --project sub -r req.txt a"); m.scannedFiles() != m.root+"/work/req.txt" {
		t.Error(m.read("calls"))
	}
	for _, line := range []string{"--directory sub add a", "add a --project=sub", "sync --directory sub", "--project sub sync"} {
		if code, _, scanned, _ := m.run("uv", line); code != 0 || !scanned {
			t.Errorf("%s: %d scanned %v", line, code, scanned)
		}
	}
}

func TestTheSourcesOfAPythonInstall(t *testing.T) {
	t.Parallel()
	for line, want := range map[string]Selectors{
		"pip install --ind https://a.example a":                 {Registries: []string{"https://a.example"}, PythonIsolated: true},
		"pip install -qihttps://a.example a":                    {Registries: []string{"https://a.example"}, PythonIsolated: true},
		"pip install -i https://a.example -r req.txt":           {Registries: []string{"https://a.example"}},
		"pip install -f deps --no-index a":                      {Registries: []string{"deps", "local:no-index"}, FindLinks: true, PythonIsolated: true},
		"uv pip install -i=https://a.example --config-file f a": {Registries: []string{"https://a.example"}, UVConfigFile: true, PythonIsolated: true},
		"uv add --default-index https://a.example a":            {Registries: []string{"https://a.example"}},
		"uv run --with a --index https://a.example python -i x": {Registries: []string{"https://a.example"}},
	} {
		m := python(t)
		tool, rest, _ := strings.Cut(line, " ")
		_, _, _, g := m.run(tool, rest)
		if got := g.Selectors; !slices.Equal(got.audit(), want.audit()) {
			t.Errorf("%s: %q", line, got.audit())
		}
	}
}

// A private package was allowed because one registry serves it. The installer
// then reads no other.
func TestAnAllowedPrivatePackageInstallsWithoutConfiguration(t *testing.T) {
	t.Parallel()
	document := `{"package":"a","resolved_versions":["1.0"],"private_registry":{"audit_extra":"registry=r"}}`
	for tool, line := range map[string]string{"pip": "install a==1.0", "uv": "pip install a==1.0"} {
		m := newMachine(t)
		m.file("document", document)
		m.file("status", "18\n")
		null, _ := os.Open(os.DevNull)
		g := newGate(m.root, "PIP_INDEX_URL=x", "UV_INDEX=x", "PIP_CONFIG_FILE=y").In(m.root, nil)
		g.Host.Stdin, g.Host.Stdout, g.Host.Stderr = null, null, null
		code := g.Dispatch(tool, strings.Fields(line))
		env := g.Host.Caller
		if pip := env.Get("PIP_CONFIG_FILE") == os.DevNull && env.Get("PIP_INDEX_URL") == ""; code != 0 || pip != (tool == "pip") {
			t.Errorf("%s: %d %q", tool, code, env.Names())
		}
		if uv := env.Get("UV_NO_CONFIG") == "1" && env.Get("UV_INDEX") == ""; uv != (tool == "uv") {
			t.Errorf("%s: %q", tool, env.Names())
		}
	}
}

func TestALocalArchiveIsRecorded(t *testing.T) {
	t.Parallel()
	m := python(t)
	os.Symlink("x.whl", m.root+"/work/deps/link.whl")
	if code, audited, _, _ := m.run("pip", "install deps/link.whl"); code != 0 || len(audited) > 0 {
		t.Error(code, audited)
	}
	if log := m.read("data/run/audit.log"); !strings.Contains(log, "LOCAL_ARTIFACT") || !strings.Contains(log, "/work/deps/x.whl sha256=e3b0c44298fc1c14") {
		t.Error(log)
	}
}
