package treescan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/scanreport"
)

// scanners installs scanners that find nothing.
func (m *machine) scanners(t *testing.T) {
	t.Helper()
	m.stub(t, "osv-scanner", `[ "$1" != --version ] || { echo osv 2.0.0; exit; }`+"\n"+readsLocks)
	m.stub(t, "syft", `[ "$1" != --version ] || { echo syft 1.0.0; exit; }
printf '{"components":[]}'`)
	m.stub(t, "grype", `case "$*" in --version) echo grype 1.0.0 ;;
*"db status"*) printf '{"valid":true,"built":"`+time.Now().UTC().Format(time.RFC3339)+`"}' ;; *) printf '{"matches":[]}' ;; esac`)
	m.stub(t, "npm", noAdvisories)
}

func (m *machine) project(t *testing.T) string {
	t.Helper()
	dir := m.dir + "/project"
	write(t, dir+"/package.json", `{"name":"app","dependencies":{"left-pad":"1.3.0"}}`)
	write(t, dir+"/package-lock.json", npmLock)
	return dir
}

func files(t *testing.T, dir string) (list []string) {
	t.Helper()
	_ = filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() {
			rel, _ := filepath.Rel(dir, path)
			list = append(list, rel)
		}
		return nil
	})
	return list
}

// repo-audit has one machine, this one: only --verbose names it.
func TestWhatAScanSaysOfItsProgress(t *testing.T) {
	for _, args := range [][]string{nil, {"--verbose"}} {
		m := newMachine(t)
		m.scanners(t)
		project := m.project(t)
		if code := Scan(m.h, "repo-audit", append(args, project)); code != 0 {
			t.Fatalf("exit %d: %s", code, m.stderr(t))
		}
		said := m.stderr(t)
		hasAll(t, "stderr", said, "repo-audit: starting project "+project, "repo-audit: finished project "+project)
		for _, line := range strings.Split(said, "\n") {
			if strings.Contains(line, "repo-audit: ") && strings.Contains(line, "local") {
				t.Errorf("a machine is named: %s", line)
			}
		}
		if verbose := strings.Contains(said, "lockfile: "+project+"/package-lock.json"); verbose != (args != nil) {
			t.Errorf("%v: %s", args, said)
		}
	}
}

// A gate or a script that scans a project names its own file. What the
// operator keeps of the day must not become that project's.
func TestAReportWithAFileOfItsOwnIsKeptNowhereElse(t *testing.T) {
	m := newMachine(t)
	m.scanners(t)
	project := m.project(t)
	before := files(t, m.data)
	out := m.dir + "/result.json"
	if code := Scan(m.h, "repo-audit", []string{project, "--deps-only", "--no-cache", "--result-out", out}); code != 0 {
		t.Fatalf("exit %d: %s", code, m.stderr(t))
	}
	if after := files(t, m.data); !slices.Equal(after, before) {
		t.Errorf("the stores changed: %q", after)
	}
	hasAll(t, "stdout", m.stdout(t), "\nDetails: "+out+"\n")

	// A gate reads its file and removes it: nobody is sent there.
	dir, err := m.h.MkdirTemp("gate.")
	if err != nil {
		t.Fatal(err)
	}
	if code := Scan(m.h, "repo-audit", []string{project, "--deps-only", "--no-cache", "--result-out", dir + "/result.json"}); code != 0 {
		t.Fatalf("exit %d: %s", code, m.stderr(t))
	}
	if text := m.stdout(t); strings.Contains(text, dir) || strings.Count(text, "VERDICT: ") != 2 {
		t.Errorf("the summary names a file that goes away:\n%s", text)
	}
	var report scanreport.Report
	if err := json.Unmarshal([]byte(read(t, out)), &report); err != nil {
		t.Fatal(err)
	}
	if report.Verdict != "GO" || report.SBOM != "" || report.Target != project || len(report.Lockfiles) != 1 || report.Lockfiles[0].Path != "package-lock.json" {
		t.Errorf("%+v", report)
	}
	hasAll(t, "the summary", m.stdout(t), out)
	hasNone(t, "the summary", m.stdout(t), m.data)

	if code := Scan(m.h, "repo-audit", []string{project, "--deps-only", "--no-cache"}); code != 0 {
		t.Fatal(m.stderr(t))
	}
	day := time.Now().Format(time.DateOnly)
	for _, name := range []string{"results/local/" + day + scanreport.ReportSuffix, "sbom/local/" + day + scanreport.SBOMSuffix} {
		if !regular(m.data + "/" + name) {
			t.Errorf("no %s in %q", name, files(t, m.data))
		}
	}
}

// The operator's report of yesterday is part of today's. When it cannot be
// read there is no report, and the files that were there stay as they were.
func TestAReportThatCannotBeAssembledIsAScanWithoutVerdict(t *testing.T) {
	m := newMachine(t)
	m.scanners(t)
	project := m.project(t)
	write(t, m.data+"/results/local/1900-01-01"+scanreport.ReportSuffix, "{")
	write(t, m.data+"/sbom/local/1900-01-01"+scanreport.SBOMSuffix, `{"components":[]}`)
	out := write(t, m.dir+"/result.json", "previous")
	before := files(t, m.data)
	if code := Scan(m.h, "repo-audit", []string{project, "--deps-only", "--no-cache"}); code == 0 {
		t.Error("exit 0")
	}
	if after := files(t, m.data); !slices.Equal(after, before) || read(t, out) != "previous" || strings.Contains(m.stdout(t), "VERDICT") {
		t.Errorf("published: %q\n%s", after, m.stdout(t))
	}
	hasAll(t, "stderr", m.stderr(t), "no verdict")
}

func TestAStoredResultIsReplayedOnlyForTheSameEvidence(t *testing.T) {
	m := newMachine(t)
	m.scanners(t)
	project := m.project(t)
	scans := func() int {
		if code := Scan(m.h, "repo-audit", []string{project, "--deps-only", "--result-out", m.dir + "/result.json"}); code != 0 {
			t.Fatal(m.stderr(t))
		}
		return strings.Count(m.seen(t, "npm.args"), "audit")
	}
	if n := scans(); n != 1 {
		t.Fatal(n)
	}
	if n := scans(); n != 1 {
		t.Errorf("the same project was scanned again: %d", n)
	}
	// A name registered since then changes what a scanner may be shown.
	write(t, m.h.Roots.Config+"/run/private-registries.json",
		`{"schema":"safe-private-registries/2","registries":{"corp":{"ecosystem":"npm","origin":"https://npm.corp.example/","namespace":["@acme/*"]}}}`)
	if n := scans(); n != 2 {
		t.Errorf("a result made before a name was registered was replayed: %d", n)
	}
	// Changing a registered registry's origin changes which lockfile entries match it.
	write(t, m.h.Roots.Config+"/run/private-registries.json",
		`{"schema":"safe-private-registries/2","registries":{"corp":{"ecosystem":"npm","origin":"https://npm2.corp.example/","namespace":["@acme/*"]}}}`)
	if n := scans(); n != 3 {
		t.Errorf("a result made for another private origin was replayed: %d", n)
	}
	write(t, project+"/package-lock.json", strings.ReplaceAll(npmLock, "1.3.0", "1.2.0"))
	if n := scans(); n != 4 {
		t.Errorf("a result of another lockfile was replayed: %d", n)
	}
}

func TestScanCacheInvalidatesOnIncludedPythonRequirements(t *testing.T) {
	m := newMachine(t)
	m.scanners(t)
	m.stub(t, "pip-audit", `for arg; do [ ! -f "$arg" ] || cat "$arg" >> "$seen.input"; done
if grep -q 'vuln-pkg' "$seen.target" 2>/dev/null; then
  printf '{"dependencies":[{"name":"vuln-pkg","version":"1.0.0","vulns":[{"id":"PYSEC-1","severity":"critical"}]}]}'
  exit 1
fi
printf '{"dependencies":[]}'`)
	project := m.dir + "/py"
	write(t, project+"/requirements.txt", "-r base.txt\n-c limits.txt\n")
	write(t, project+"/base.txt", "safe-pkg==1.0.0\n")
	write(t, project+"/limits.txt", "safe-pkg<2\n")
	out := m.dir + "/result.json"
	scan := func() int {
		if code := Scan(m.h, "repo-audit", []string{project, "--deps-only", "--result-out", out}); code != 0 {
			t.Fatal(m.stderr(t))
		}
		return strings.Count(m.seen(t, "pip-audit.args"), "-f json")
	}
	if n := scan(); n != 1 {
		t.Fatalf("first scan count=%d", n)
	}
	if n := scan(); n != 1 {
		t.Fatalf("unchanged project scanned again: %d", n)
	}
	// Editing an included -r file must invalidate the cache.
	write(t, project+"/base.txt", "vuln-pkg==1.0.0\n")
	if n := scan(); n != 2 {
		t.Fatalf("stale cache hit after editing -r base.txt: count=%d", n)
	}
	// Editing an included -c file must invalidate the cache.
	write(t, project+"/limits.txt", "vuln-pkg<2\n")
	if n := scan(); n != 3 {
		t.Fatalf("stale cache hit after editing -c limits.txt: count=%d", n)
	}
	// Remote URL includes must not be cached.
	write(t, project+"/requirements.txt", "-r https://example.test/base.txt\n")
	if n := scan(); n != 4 {
		t.Fatalf("remote include count=%d", n)
	}
	if n := scan(); n != 5 {
		t.Fatalf("remote include was cached: count=%d", n)
	}
}

func TestANestedProjectOutsideTheWorkspaceIsLeftOutOfADependencyScan(t *testing.T) {
	m := newMachine(t)
	m.scanners(t)
	project := m.project(t)
	write(t, project+"/examples/demo/package.json", `{"name":"demo"}`)
	write(t, project+"/examples/demo/package-lock.json", strings.ReplaceAll(npmLock, "left-pad", "right-pad"))
	write(t, project+"/package.json", `{"name":"app","workspaces":["packages/*"],"dependencies":{"left-pad":"1.3.0"}}`)
	args := []string{project, "--deps-only", "--no-cache", "--result-out", m.dir + "/result.json"}
	if code := Scan(m.h, "repo-audit", args); code != 0 {
		t.Fatal(m.stderr(t))
	}
	hasNone(t, "osv-scanner", m.seen(t, "osv-scanner.input"), "right-pad")
	hasAll(t, "stderr", m.stderr(t), "examples/demo", "safe audit repo-audit")
	if n := strings.Count(m.seen(t, "npm.args"), "audit"); n != 1 {
		t.Errorf("npm audit ran %d times", n)
	}
	// A scan of the whole project keeps it.
	if code := Scan(m.h, "repo-audit", []string{project, "--result-out", m.dir + "/result.json"}); code != 0 {
		t.Fatal(m.stderr(t))
	}
	hasAll(t, "osv-scanner", m.seen(t, "osv-scanner.input"), "right-pad")
}

func TestAMissingScannerStopsAScanNobodyWatches(t *testing.T) {
	m := newMachine(t)
	m.stub(t, "syft", "true")
	if code := Scan(m.h, "repo-audit", []string{m.project(t)}); code != 2 {
		t.Errorf("exit %d: %s", code, m.stderr(t))
	}
	hasAll(t, "the guidance", m.stdout(t)+m.stderr(t), "osv-scanner", "grype", "safe audit setup")
}

func TestTheRequestsThatAreRefused(t *testing.T) {
	m := newMachine(t)
	machines := map[string]string{
		"dash": `{"machines":{"dash":{"type":"ssh","host":"-oProxyCommand=x"}}}`,
		"two":  `{"machines":{"local":{"type":"local"},"other":{"type":"local"}}}`,
	}
	for _, tc := range []struct {
		machines, command string
		args              []string
		want              string
	}{
		{"two", "repo-audit", []string{m.dir + "/gone"}, "is not a directory"},
		{"dash", "machine-audit", []string{"--machine", "dash"}, "starts with a dash"},
		{"two", "machine-audit", []string{"--all", "--result-out", m.dir + "/x"}, "one result document"},
	} {
		write(t, m.machinesFile(), machines[tc.machines])
		code := Scan(m.h, tc.command, tc.args)
		if code == 0 || !strings.Contains(m.stderr(t), tc.want) {
			t.Errorf("%s %q: exit %d, %s", tc.command, tc.args, code, m.stderr(t))
		}
		_ = m.h.Stderr.Truncate(0)
	}
}

func TestRequirementFilesAreThoseOfWhereTheCommandStarted(t *testing.T) {
	m := newMachine(t)
	m.scanners(t)
	m.stub(t, "pip-audit", `printf '{"dependencies":[]}'`)
	here := t.TempDir()
	project := m.dir + "/python"
	write(t, here+"/deps/prod.txt", "left-pad==1.3.0\n")
	write(t, project+"/deps/prod.txt", "other==1\n")
	write(t, project+"/requirements.txt", "")
	t.Chdir(here)
	args := []string{"--machine", "local", "--project", project, "--deps-only", "--no-cache", "--pip-requirement", "deps/prod.txt", "--result-out", m.dir + "/x"}
	if code := Scan(m.h, "machine-audit", args); code != 0 {
		t.Fatal(m.stderr(t))
	}
	hasAll(t, "pip-audit", m.seen(t, "pip-audit.args"), "-r "+here+"/deps/prod.txt -f json")
	hasNone(t, "pip-audit", m.seen(t, "pip-audit.args"), project+"/deps")
}

func TestAScanLeavesNothingInItsScratch(t *testing.T) {
	m := newMachine(t)
	m.scanners(t)
	project := m.project(t)
	for _, args := range [][]string{{project}, {project, "--full"}, {project, "--result-out", m.dir + "/gone/result.json"}} {
		Scan(m.h, "repo-audit", args)
		if left := files(t, m.h.Scratch()); len(left) != 0 {
			t.Errorf("%q: %q", args, left)
		}
	}
	hasAll(t, "stderr", m.stderr(t), "--result-out directory is not writable: "+m.dir+"/gone")
}

func TestAnInterruptionEndsTheScan(t *testing.T) {
	m := newMachine(t)
	m.scanners(t)
	m.stub(t, "osv-scanner", `kill -TERM `+strconv.Itoa(os.Getpid())+`; sleep 60`)
	out := m.dir + "/result.json"
	if code := Scan(m.h, "repo-audit", []string{m.project(t), "--deps-only", "--no-cache", "--result-out", out}); code != 130 {
		t.Errorf("exit %d", code)
	}
	if regular(out) || m.seen(t, "npm.args") != "" {
		t.Error("the scan went on")
	}
	hasAll(t, "stderr", m.stderr(t), "interrupted")
}

func TestDiffMakesTheFirstScanItNeeds(t *testing.T) {
	m := newMachine(t)
	m.scanners(t)
	project := m.project(t)
	write(t, m.machinesFile(), `{"machines":{"local":{"type":"local","scan_root":"`+project+`"}}}`)
	if code := Diff(m.h, nil); code != 0 {
		t.Fatal(m.stderr(t))
	}
	hasAll(t, "stderr", m.stderr(t), "local: no previous SBOM to diff")
	day := time.Now().Format(time.DateOnly)
	const before = "2020-01-02"
	write(t, m.data+"/sbom/local/"+before+scanreport.SBOMSuffix, `{"components":[{"name":"gone","version":"1","purl":"pkg:npm/gone@1"}]}`)
	write(t, m.data+"/results/local/"+before+scanreport.ReportSuffix, read(t, m.data+"/results/local/"+day+scanreport.ReportSuffix))
	runs := m.seen(t, "syft.args")
	if code := Diff(m.h, []string{"--machine", "local"}); code != 0 {
		t.Fatal(m.stderr(t))
	}
	hasAll(t, "the difference", m.stdout(t), "SAFE-AUDIT DIFF - local", before, "Removed:  1")
	if m.seen(t, "syft.args") != runs {
		t.Error("a machine with a scan was scanned again")
	}
	if code := Diff(m.h, []string{"--since", "not a date"}); code != 1 {
		t.Errorf("exit %d", code)
	}
	hasAll(t, "stderr", m.stderr(t), "unsupported --since value: not a date")
}

func TestScanAppliesKEVCatalogToOSVSeverity(t *testing.T) {
	m := newMachine(t)
	m.scanners(t)
	m.stub(t, "osv-scanner", `[ "$1" != --version ] || { echo osv 2.0.0; exit; }
printf '{"results":[{"packages":[{"package":{"name":"left-pad","version":"1.3.0","ecosystem":"npm"},"vulnerabilities":[{"id":"GHSA-test-1","aliases":["CVE-2026-4242"],"database_specific":{"severity":"MODERATE"}}]}]}]}'
exit 1`)
	project := m.project(t)
	now := strconv.FormatInt(time.Now().Unix(), 10)
	write(t, m.data+"/ioc/catalogs/cisa-kev.json", `{"count":1,"vulnerabilities":[{"cveID":"CVE-2026-4242"}]}`)
	write(t, m.data+"/ioc/catalogs/cisa-kev-fetched", now+"\n")
	out := m.dir + "/kev.json"
	if code := Scan(m.h, "repo-audit", []string{project, "--deps-only", "--no-cache", "--result-out", out}); code != 0 {
		t.Fatalf("exit %d: %s", code, m.stderr(t))
	}
	var report scanreport.Report
	if err := json.Unmarshal([]byte(read(t, out)), &report); err != nil {
		t.Fatal(err)
	}
	if report.CVE.High != 1 || report.CVE.Medium != 0 {
		t.Fatalf("KEV-listed advisory not raised to high: %+v", report.CVE.Bands)
	}
}
