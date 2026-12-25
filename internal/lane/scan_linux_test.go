package lane

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/projectlane"
)

// auditor puts a stand-in for safe-audit beside the program. It notes where it
// ran and does what script says; $out is the file it is asked to write.
func auditor(t *testing.T, r *Run, script string) (ranIn func() string) {
	t.Helper()
	bin, note := r.Gate.Host.Dir, filepath.Dir(r.Project)+"/ran"
	write(t, bin+"/safe-audit", "#!/bin/sh\npwd >> "+note+"\nfor out; do :; done\n"+script+"\n")
	if err := os.Chmod(bin+"/safe-audit", 0o700); err != nil {
		t.Fatal(err)
	}
	return func() string { raw, _ := os.ReadFile(note); return string(raw) }
}

const found = `printf '{"audit_totals":{"critical":2,"by_ecosystem":{"npm":{"critical":2}}},"tool_status":{},"ecosystem_audits":[]}' > "$out"`

func TestTheScanOfAProjectIsKept(t *testing.T) {
	for name, tc := range map[string]struct {
		script, reason string
		change         bool
	}{
		"it found something":            {script: found},
		"the lockfile changed under it": {script: found + "; printf '{}' > package-lock.json", change: true},
		"it failed":                     {script: "exit 3", reason: "failed"},
		"it left nothing":               {script: "exit 0", reason: "no_result"},
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := newRun(t, tool{})
			lock := r.Project + "/package-lock.json"
			write(t, lock, `{"lockfileVersion":3}`)
			if err := os.Chtimes(lock, time.Time{}, time.Now().Add(-time.Minute)); err != nil {
				t.Fatal(err)
			}
			auditor(t, r, tc.script)
			if err := r.Storage.Prepare("scans"); err != nil {
				t.Fatal(err)
			}
			store := scanStore(r.Gate.Host)
			before := projectlane.KeptScan{Project: r.Project, Last: &projectlane.ReportScan{Status: "completed", ReadAt: "2026-01-02T03:04:05Z", Summary: &projectlane.ScanSummary{SchemaVersion: 1}}}
			if err := store.Save(before); err != nil {
				t.Fatal(err)
			}
			if code := scanProject(r.Gate.Host, []string{r.Project, "sha256:judged", lock}, nil); code != 0 {
				t.Fatal(code)
			}
			got := store.Known(r.Project, time.Now())
			switch {
			case tc.reason != "":
				if got.Failed == nil || got.Failed.Reason != tc.reason || got.Last == nil || got.Last.ReadAt != before.Last.ReadAt {
					t.Errorf("%+v, %+v", got.Failed, got.Last)
				}
			case got.Failed != nil || got.Last == nil || got.Last.Summary.CriticalTotal != 2 || (got.Lockfile == "") != tc.change:
				t.Errorf("%+v", got)
			}
		})
	}
}

// The record is there before the scanners start: one that is killed is said.
func TestAScanThatIsKilledWasNoted(t *testing.T) {
	r, _ := newRun(t, tool{})
	if err := r.Storage.Prepare("scans"); err != nil {
		t.Fatal(err)
	}
	copied := filepath.Dir(r.Project) + "/seen"
	auditor(t, r, "cp "+scanStore(r.Gate.Host).Dir+"/*.json "+copied+"\nexit 1")
	scanProject(r.Gate.Host, []string{r.Project, ""}, nil)
	raw, err := os.ReadFile(copied)
	var kept projectlane.KeptScan
	if err != nil || json.Unmarshal(raw, &kept) != nil || kept.Failed == nil || kept.Failed.Reason != "interrupted" {
		t.Errorf("%v: %s", err, raw)
	}
}

// filtering is a manager with a package whose name is private.
type filtering struct{ tool }

func (filtering) ForScan(_ *Run, name string, raw []byte) ([]byte, int) {
	if name != "package-lock.json" {
		return raw, 0
	}
	return []byte(strings.ReplaceAll(string(raw), "secret", "")), strings.Count(string(raw), "secret")
}

func TestAScanReadsNoPrivateName(t *testing.T) {
	r, said := newRun(t, filtering{})
	write(t, r.Project+"/package.json", "{}")
	write(t, r.Project+"/package-lock.json", `{"lockfileVersion":3,"packages":{"secret":{}}}`)
	if err := r.Storage.Prepare("scans"); err != nil {
		t.Fatal(err)
	}
	store := scanStore(r.Gate.Host)
	copied := store.Copy(r.Project)
	write(t, copied+"/left/behind", "x")
	if !r.readable(copied) || !strings.Contains(said(), "1 package(s) are left out of it") {
		t.Fatal(said())
	}
	if Exists(copied + "/left") {
		t.Error("what another scan left is still there")
	}
	ran := auditor(t, r, "grep -r secret . && exit 1\n"+found)
	scanProject(r.Gate.Host, []string{r.Project, "sha256:judged", r.Project + "/package-lock.json"}, nil)
	if got := store.Known(r.Project, time.Now()); got.Last == nil || strings.TrimSpace(ran()) != copied || Exists(copied) {
		t.Errorf("%+v, in %s", got, ran())
	}
}

// The command leaves a process behind that has the claim, and does not wait.
func TestACommandStartsTheScanThatIsDue(t *testing.T) {
	r, said := newRun(t, tool{})
	write(t, r.Project+"/package-lock.json", `{"lockfileVersion":3}`)
	auditor(t, r, "exit 0")
	bin, note := r.Gate.Host.Dir, filepath.Dir(r.Project)+"/started"
	end := note + ".go"
	r.Gate.Host.Exe = bin + "/safe-core"
	write(t, bin+"/safe-core", "#!/bin/sh\necho \"$1 $2 $3 $4 in $PWD, $(ps -o sid= -p $$ | tr -d ' ') is $$, $(readlink /proc/self/fd/0)\" > "+note+"\nwhile [ ! -e "+end+" ]; do sleep 0.05; done\n")
	if err := os.Chmod(bin+"/safe-core", 0o700); err != nil {
		t.Fatal(err)
	}
	r.scan()
	if !strings.Contains(said(), "none of this project yet; a new one runs on its own") {
		t.Error(said())
	}
	until := time.Now().Add(20 * time.Second)
	raw, _ := os.ReadFile(note)
	for ; len(raw) == 0 && time.Now().Before(until); raw, _ = os.ReadFile(note) {
		time.Sleep(20 * time.Millisecond)
	}
	fields := strings.Fields(string(raw))
	want := ScanCommand + " " + r.Project + " " + r.diskLock() + " " + r.Project + "/package-lock.json in /,"
	if !strings.HasPrefix(string(raw), want) || len(fields) != 10 || fields[6]+"," != fields[8] || fields[9] != "/dev/null" {
		t.Errorf("got %s, want %s", raw, want)
	}
	r.scan()
	if !strings.Contains(said(), "one runs now, and the next command says") {
		t.Error("a second scan started beside the first: " + said())
	}
	write(t, end, "")
	store := scanStore(r.Gate.Host)
	claim, _ := store.Claim(r.Project)
	for ; claim == nil && time.Now().Before(until); claim, _ = store.Claim(r.Project) {
		time.Sleep(20 * time.Millisecond)
	}
	if claim == nil {
		t.Fatal("the claim did not end with the process")
	}
	claim.Close()
}

func TestWithoutAnAuditorTheCommandSaysSo(t *testing.T) {
	r, said := newRun(t, tool{})
	r.scan()
	if !strings.Contains(said(), "none of this project yet; a new one could not start ("+projectlane.ScanReasonMessages["no_audit"]+")") {
		t.Error(said())
	}
}
