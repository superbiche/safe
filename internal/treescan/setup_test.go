package treescan

import (
	"crypto/rand"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/auditmachine"
)

func machineNamed(t *testing.T, m *machine, name string) auditmachine.Machine {
	t.Helper()
	machines, err := auditmachine.Load(m.machinesFile())
	if err != nil {
		t.Fatal(err)
	}
	targets, err := machines.Targets([]string{"--machine", name})
	if err != nil || len(targets) != 1 {
		t.Fatal(targets, err)
	}
	return targets[0]
}

func TestScannersGoFromOneMachineToAnother(t *testing.T) {
	m := newMachine(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program := read(t, self)
	for _, name := range auditmachine.CoreTools() {
		writeMode(t, m.h.Roots.Home+"/.local/bin/"+name, program, 0o755)
	}
	bundle := m.dir + "/scanners.tar.gz"
	if code := Setup(m.h, []string{"--create-bundle", bundle}); code != 0 {
		t.Fatalf("exit %d: %s", code, m.stderr(t))
	}
	m.scanners(t) // the scan that checks the other machine runs here
	o := m.reach(t, "")
	project := o.project(t)
	if code := Setup(m.h, []string{"--machine", "far", "--bundle", bundle, "--validate-path", project}); code != 0 {
		t.Fatalf("exit %d: %s", code, m.stderr(t))
	}
	for _, name := range auditmachine.CoreTools() {
		if read(t, o.home+"/.local/bin/"+name) != program {
			t.Errorf("%s is another program there", name)
		}
	}
	hasAll(t, "stderr", m.stderr(t), "verified far: "+o.home+"/.local/bin/syft (syft 2.0.0)")
	o.left(t)
}

func TestSetupUpdatesAnOldDatabaseOnce(t *testing.T) {
	m := newMachine(t)
	m.scanners(t)
	old := time.Now().Add(-8 * 24 * time.Hour).UTC().Format(time.RFC3339)
	m.stub(t, "grype", `now=$(date -u +%Y-%m-%dT%H:%M:%SZ); case "$*" in --version) echo grype 1 ;;
"db update") touch "$seen.updated" ;;
*"db status"*) [ -e "$seen.updated" ] || now=`+old+`; printf '{"valid":true,"built":"%s"}' "$now" ;; *) printf '{"matches":[]}' ;; esac`)
	if code := Setup(m.h, []string{"--validate-path", m.project(t)}); code != 0 {
		t.Fatalf("exit %d: %s", code, m.stderr(t))
	}
	if n := strings.Count(m.seen(t, "grype.args"), "db update"); n != 1 {
		t.Errorf("updated %d times", n)
	}
	hasAll(t, "stderr", m.stderr(t), "stale, built="+old)
}

func TestWhatGrypeSaysOfItsDatabase(t *testing.T) {
	m := newMachine(t)
	cwd := t.TempDir()
	for answer, want := range map[string]string{
		`{"valid":true,"built":"2020-01-01T00:00:00Z"}`: "stale", `{"valid":false,"error":"no db"}`: "invalid", `{"valid":true}`: "ok",
		`null`: "error", ``: "error", `text`: "error", `{"valid":true,"built":"` + time.Now().UTC().Format(time.RFC3339) + `"}`: "ok",
	} {
		m.stub(t, "grype", "printf '%s' '"+answer+"'")
		if state := grypeState(m.ctx, m.tools, cwd, m.tools.Resolve("grype")); state.Status != want || state.Healthy != (want == "ok") {
			t.Errorf("%s: %+v", answer, state)
		}
	}
	if state := grypeState(m.ctx, m.tools, cwd, ""); state.Healthy {
		t.Error("no grype")
	}
}

// A shim starts a program that stays on this machine.
func TestTheProgramBehindAShimIsWhatIsCopied(t *testing.T) {
	m := newMachine(t)
	home := m.h.Roots.Home
	shim := home + "/.local/share/mise/shims/syft"
	real := writeMode(t, home+"/.local/share/mise/installs/syft/1/syft", "#!/bin/sh\necho syft 1\n", 0o755)
	writeMode(t, shim, "#!/bin/sh\n", 0o755)
	if _, err := m.program("syft"); err == nil {
		t.Error("a shim, and no mise to ask")
	}
	m.stub(t, "mise", `[ "$*" = "which syft" ] && [ "$PWD" = "`+home+`" ] && echo `+real)
	if got, err := m.program("syft"); err != nil || got != real {
		t.Error(got, err)
	}
	m.stub(t, "mise", `echo `+shim)
	if got, err := m.program("syft"); err == nil {
		t.Errorf("mise answered with the shim: %s", got)
	}
	// The wrapper of safe is not asked.
	writeMode(t, home+"/.local/bin/mise", "#!/usr/bin/env bash\n# safe-gate-wrapper\necho "+real+"\n", 0o755)
	if got := m.mise(); got == home+"/.local/bin/mise" {
		t.Error("the wrapper of safe would be asked")
	}
	if _, err := m.program("grype"); err == nil {
		t.Error("a scanner that is not here")
	}
}

func TestTheFormatsOsvScannerReads(t *testing.T) {
	m := newMachine(t)
	m.stub(t, "osv-scanner", `case "$*" in --version) echo osv 2 ;; *bun.lock) echo "could not determine extractor" >&2; exit 127 ;;
*uv.lock) echo "network is down" >&2; exit 1 ;; *) echo "extraction failed on specified lockfile" >&2; exit 127 ;; esac`)
	if code := LockfileSupport(m.h, []string{"--json"}); code != 0 {
		t.Fatal(m.stderr(t))
	}
	var got lockfileSupport
	if err := json.Unmarshal([]byte(m.stdout(t)), &got); err != nil {
		t.Fatal(err)
	}
	if got.OK || strings.Join(got.Unsupported, " ") != "bun.lock" || strings.Join(got.Unknown, " ") != "uv.lock" || len(got.Formats) != len(osvFormats) {
		t.Errorf("%+v", got)
	}
	hasNone(t, "the probe", m.seen(t, "osv-scanner.args"), "--all-packages") // it is offline, on empty files
	if code := LockfileSupport(m.h, nil); code != 1 {
		t.Errorf("exit %d", code)
	}
}

func TestATraceOfACompromise(t *testing.T) {
	m := newMachine(t)
	root := m.dir + "/root"
	write(t, root+"/app/package-lock.json", "{\n \"node_modules/evil-pkg\": {}\n}\n")
	write(t, root+"/app/notes.md", "evil-pkg is bad\nsee collect.example/x\r\n")
	write(t, root+"/app/loader.mjs", "")
	write(t, root+"/bin/tool", "collect.example\x00")
	if err := os.Symlink("notes.md", root+"/app/linked.md"); err != nil {
		t.Fatal(err)
	}
	list := write(t, m.dir+"/list.json", `{"id":"CASE 1/a","packages":[{"name":"evil-pkg"}],"files":["*.mjs"],"strings":["collect.example"],"processes":["`+rand.Text()+`"]}`)
	if code := IOC(m.h, []string{"--list", list, "--root", root}); code != 0 {
		t.Fatal(m.stderr(t))
	}
	path := strings.TrimSpace(m.stdout(t))
	if want := m.data + "/ioc/" + time.Now().Format(time.DateOnly) + "-CASE_1_a.json"; path != want {
		t.Errorf("%s instead of %s", path, want)
	}
	var doc struct {
		IOC   struct{ ID string }
		Scans []iocHits
	}
	if err := json.Unmarshal([]byte(read(t, path)), &doc); err != nil || len(doc.Scans) != 1 || doc.IOC.ID != "CASE 1/a" {
		t.Fatal(err, read(t, path))
	}
	got, _ := json.Marshal([][]string{doc.Scans[0].Packages, doc.Scans[0].Files, doc.Scans[0].Strings, doc.Scans[0].Processes})
	want, _ := json.Marshal([][]string{{root + `/app/package-lock.json:2: "node_modules/evil-pkg": {}`}, {root + "/app/loader.mjs"}, {root + "/app/notes.md:2:see collect.example/x"}, {}})
	if string(got) != string(want) {
		t.Errorf("%s", got)
	}
	if code := IOC(m.h, []string{"../../etc"}); code != 1 {
		t.Error("a path was taken for an advisory")
	}
}
