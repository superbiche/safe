package npmgate

import (
	"bufio"
	"bytes"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/superbiche/safe/internal/gate"
)

// corpusVariable names a file of command lines as npm's own parser reads them
// (tests/lib/npm-option-corpus.cjs). tests/live/npm_option_oracle.sh writes it
// from the npm of the machine.
const corpusVariable = "SAFE_TEST_NPM_CORPUS"

// word decodes one member of a list of the corpus.
func word(t *testing.T, encoded string) string {
	if encoded == "%00" {
		return ""
	}
	decoded, err := url.PathUnescape(encoded)
	if err != nil {
		t.Errorf("a member of the corpus: %v", err)
	}
	return decoded
}

func words(t *testing.T, list string) (out []string) {
	if list == "" || list == "%" {
		return nil
	}
	for _, encoded := range strings.Split(list, ",") {
		out = append(out, word(t, encoded))
	}
	return out
}

// fetches lists what npm would fetch for a line of the corpus, and whether the
// project is scanned for it.
func fetches(operands, selected []string, call, global bool, class Class) (specs []string, scan bool) {
	switch class {
	case ClassInstall, ClassUpdate, ClassInstallTest:
		specs, scan = operands, !global
	case ClassCI, ClassInstallCITest:
		scan = !global
	case ClassExec:
		switch {
		case len(selected) > 0:
			specs = selected
		case !call && len(operands) > 0:
			specs = operands[:1]
		}
	}
	var spelled []string
	for _, spec := range specs {
		if spec != "" {
			spelled = append(spelled, gate.NpmSpec(spec))
		}
	}
	slices.Sort(spelled)
	return slices.Compact(spelled), scan
}

// For every command line the gate refuses, or audits exactly what npm fetches
// and starts npm with the arguments as they were typed.
func TestTheGateReadsACorpusAsNpmDoes(t *testing.T) {
	path := os.Getenv(corpusVariable)
	if path == "" {
		t.Skip(corpusVariable + " names no corpus")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	var next sync.Mutex
	var group sync.WaitGroup
	at, passed, refused := 0, 0, 0
	for range 8 {
		group.Add(1)
		go func() {
			defer group.Done()
			m := newMachine(t)
			m.program("node/npm", strings.Replace(npm, `echo "npm $*"`, `printf '%s\0' "$@" >"$root/started"`, 1))
			m.program("bin/safe-audit", strings.Replace(auditor, `echo "$2" >>"$root/audited"`, `printf '%s\0' "$2" >>"$root/audited"`, 1))
			for {
				next.Lock()
				n := at
				at++
				next.Unlock()
				if n >= len(lines) {
					return
				}
				ok := m.reads(t, strings.Split(lines[n], "\t"))
				next.Lock()
				if ok {
					passed++
				} else {
					refused++
				}
				next.Unlock()
			}
		}()
	}
	group.Wait()
	t.Logf("%d lines: %d go through, %d are refused", len(lines), passed, refused)
	if len(lines) < 100 || passed < len(lines)/10 {
		t.Errorf("the corpus proves nothing: %d of %d lines go through", passed, len(lines))
	}
}

// reads runs the gate over a line of the corpus. It reports whether npm
// started.
func (m *machine) reads(t *testing.T, fields []string) bool {
	args, remain, selected := words(t, fields[0]), words(t, fields[1]), words(t, fields[4])
	cmd := m.command("")
	cmd.Args = append(cmd.Args[:1], args...)
	var errs bytes.Buffer
	cmd.Stderr = &errs
	cmd.Run()
	take := func(name string) string {
		raw, _ := os.ReadFile(m.root + "/" + name)
		os.Remove(m.root + "/" + name)
		return string(raw)
	}
	started, audited := take("started"), take("audited")
	if code := cmd.ProcessState.ExitCode(); code != 0 {
		refusals := 0
		for lines := bufio.NewScanner(&errs); lines.Scan(); {
			if strings.HasPrefix(lines.Text(), "safe: BLOCKED ") {
				refusals++
			}
		}
		if code != 100 && code != 102 || refusals != 1 || started != "" {
			t.Errorf("%q: exit %d with %d refusals, npm started: %q", args, code, refusals, started)
		}
		return false
	}
	if want := strings.Join(args, "\x00") + "\x00"; started != want && !(len(args) == 0 && started == "\x00") {
		t.Errorf("%q: npm was started with %q", args, started)
	}
	class, operands := Class(""), []string(nil)
	if fields[3] != "-" {
		class, operands = TargetClass(fields[3]), remain[1:]
	}
	specs, scan := fetches(operands, selected, fields[5] == "1", fields[2] == "1", class)
	// The project is the one of --prefix, and no directory of that name has one.
	scan = scan && Parse(args).Prefix == ""
	got := strings.Split(strings.TrimSuffix(strings.ReplaceAll(audited, "scan\n", ""), "\x00"), "\x00")
	got = slices.DeleteFunc(got, func(spec string) bool { return spec == "" })
	slices.Sort(got)
	got = slices.Compact(got)
	// npm refuses a call string beside a package. The gate audits the package
	// anyway: a later npm could accept both.
	if class == ClassExec && fields[5] == "1" && len(selected) == 0 && len(operands) > 0 && slices.Equal(got, []string{gate.NpmSpec(operands[0])}) {
		got = nil
	}
	if !slices.Equal(got, specs) {
		t.Errorf("%q: npm fetches %q, the gate audited %q", args, specs, got)
	}
	if scanned := strings.Contains(audited, "scan\n"); scanned != scan {
		t.Errorf("%q: the project was scanned: %v, want %v (npm's global mode: %s)", args, scanned, scan, fields[2])
	}
	if class != "" && class != ClassScriptHold && len(fields) > 6 && fields[6] == "1" {
		t.Errorf("%q: a global location went through", args)
	}
	return true
}
