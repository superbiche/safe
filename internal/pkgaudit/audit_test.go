package pkgaudit

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/auditcli"
	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/roots"
)

// A desk is an auditor in a home of its own. No request leaves it: the test
// answers them.
type desk struct {
	*Auditor
	t *testing.T
	// answers are the documents of the network by address; a query of the
	// advisory database is answered by its package and version.
	answers map[string]string
	asked   []string // every address, with the body of a query
	asking  sync.Mutex
	// published counts how many times the peers were told of a change.
	published int
}

var noon = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func newDesk(t *testing.T, environ ...string) *desk {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	h := &host.Host{
		Name: "safe-audit", Version: "9.9.9", Dir: dir, Caller: callerenv.Capture(append([]string{"HOME=" + dir + "/home"}, environ...)),
		Roots: roots.Roots{Home: dir + "/home", Config: dir + "/config", Data: dir + "/data", Cache: dir + "/cache"},
	}
	d := &desk{t: t, answers: map[string]string{}}
	h.Stdin, h.Stdout, h.Stderr = d.stream(dir+"/in"), d.stream(dir+"/out"), d.stream(dir+"/err")
	d.Auditor = New(h, auditcli.Entry{Stores: "all"}, Peers{
		Decisions: func() []PeerDecision { return nil }, Publish: func() { d.published++ },
	})
	d.now = func() time.Time { return noon }
	d.request = d.answer
	d.sasTransport = deskTransport{d}
	t.Cleanup(func() { d.Close(0) })
	for _, made := range []string{"/config/run", "/data/audit/checks", "/data/audit/ioc/catalogs"} {
		if err := os.MkdirAll(dir+made, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	d.configure(`{"install":{"cooldown_days":0,"socket":{"mode":"never"},"auto_allow_tolerate":["socket_disabled"]}}`)
	// A recent catalog: without one, every severity is the worst of its sources.
	d.write("data/audit/ioc/catalogs/cisa-kev.json", `{"count":1,"vulnerabilities":[{"cveID":"CVE-2020-0001"}]}`)
	d.write("data/audit/ioc/catalogs/cisa-kev-fetched", "1798113600\n")
	return d
}

func (d *desk) stream(path string) *os.File {
	d.t.Helper()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		d.t.Fatal(err)
	}
	d.t.Cleanup(func() { file.Close() })
	return file
}

func (d *desk) path(name string) string { return d.host.Dir + "/" + name }

func (d *desk) write(name, text string) string {
	d.t.Helper()
	path := d.path(name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		d.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		d.t.Fatal(err)
	}
	return path
}

func (d *desk) configure(text string) {
	d.write("config/run/config.json", text)
	d.policy = nil
}

func (d *desk) answer(_ io.Writer, args ...string) ([]byte, error) {
	address, body := "", ""
	for i, arg := range args {
		if strings.HasPrefix(arg, "https://") || strings.HasPrefix(arg, "http://") {
			address = arg
		}
		if arg == "-K" && i+1 < len(args) {
			raw, err := os.ReadFile(args[i+1])
			if err != nil {
				return nil, err
			}
			line := strings.TrimSpace(string(raw))
			if rest, ok := strings.CutPrefix(line, `url = "`); ok {
				rest = strings.TrimSuffix(rest, `"`)
				address = strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(rest)
			}
		}
		if arg == "-d" {
			body = args[i+1]
			if file, ok := strings.CutPrefix(body, "@"); ok {
				raw, err := os.ReadFile(file)
				if err != nil {
					return nil, err
				}
				body = string(raw)
			}
		}
	}
	return d.reply(address, body)
}

// deskTransport gives the same answers to the client of Sas.
type deskTransport struct{ d *desk }

func (t deskTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	raw, err := t.d.reply(request.URL.String(), string(body))
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, ContentLength: int64(len(raw)), Body: io.NopCloser(bytes.NewReader(raw)), Request: request}, nil
}

// reply answers one question, and notes that it was asked.
func (d *desk) reply(address, body string) ([]byte, error) {
	d.asking.Lock()
	d.asked = append(d.asked, address+body)
	d.asking.Unlock()
	key := address
	if body != "" {
		var query osvQuery
		json.Unmarshal([]byte(body), &query) //nolint:errcheck
		key = query.Package.Name + "@" + query.Version + query.PageToken
		if strings.HasSuffix(address, "querybatch") {
			key = "querybatch"
		}
	}
	if answer, ok := d.answers[key]; ok {
		return []byte(answer), nil
	}
	if body != "" {
		return []byte(`{}`), nil
	}
	return nil, errors.New("404")
}

// run runs a command, and gives its exit status and what it wrote.
func (d *desk) run(command func([]string) int, args ...string) (code int, out, errOut string) {
	d.t.Helper()
	d.host.Stdout, d.host.Stderr = d.stream(d.path("out")), d.stream(d.path("err"))
	d.decisions, d.peersRead, d.blocks = nil, false, nil
	code = command(args)
	return code, d.read("out"), d.read("err")
}

func (d *desk) read(name string) string {
	d.t.Helper()
	raw, err := os.ReadFile(d.path(name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		d.t.Fatal(err)
	}
	return string(raw)
}

func (d *desk) give(text string) { d.host.Stdin = d.input(text) }

func (d *desk) input(text string) *os.File {
	d.t.Helper()
	file, err := os.Open(d.write("in", text))
	if err != nil {
		d.t.Fatal(err)
	}
	d.t.Cleanup(func() { file.Close() })
	return file
}

func (d *desk) store() map[string]any {
	d.t.Helper()
	store, err := d.readStore(installStore)
	if err != nil {
		d.t.Fatal(err)
	}
	return store
}

const highAdvisory = `{"vulns":[{"id":"GHSA-high-0001","database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":"npm","name":"left"},` +
	`"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}]}`

func (d *desk) gateNpm(spec string) (int, string) {
	d.t.Helper()
	code, _, errOut := d.run(d.Package, spec, "--ecosystem", "npm", "--gate", "install")
	return code, errOut
}

func TestCapturedSocketDisclosure(t *testing.T) {
	a := audit{q: &question{gate: true}}
	a.SocketConsent.Required = true
	a.Lines.Socket = "the outstanding Socket reading, including its override clarification"
	if got := a.capturedSocketHint(true, false); got != a.Lines.Socket {
		t.Fatalf("the terminal needs the same reading as the captured report, got %q", got)
	}
	if a.capturedSocketHint(true, true) != "" || a.capturedSocketHint(false, false) != "" {
		t.Fatal("duplicate or unattended disclosure")
	}
	a.q.json = true
	if a.capturedSocketHint(true, false) != "" {
		t.Fatal("a JSON request should not mirror a human report")
	}
	a.q.json, a.q.gate = false, false
	if a.capturedSocketHint(true, false) != "" {
		t.Fatal("a standalone report is not an install decision")
	}
	a.q.gate, a.SocketConsent.Required = true, false
	if a.capturedSocketHint(true, false) != "" {
		t.Fatal("no expected Socket check to explain")
	}
}

func TestTheVerdictIsTheExitStatusOfTheGate(t *testing.T) {
	d := newDesk(t)
	d.answers["left@1.0.0"] = highAdvisory
	d.answers["bad@1.0.0"] = `{"vulns":[{"id":"MAL-2026-1"}]}`
	d.write("config/run/blocked.json", `{"packages":{"evil":{"reason":"no"}}}`)
	for spec, want := range map[string]int{
		"fine@1.0.0": exitLocalApproval, // clean but for the cause the configuration accepts
		"left@1.0.0": exitWarn, "bad@1.0.0": exitBlock, "evil@1.0.0": exitBlock,
	} {
		if code, errOut := d.gateNpm(spec); code != want {
			t.Errorf("%s: exit %d, want %d\n%s", spec, code, want, errOut)
		}
	}
	code, out, _ := d.run(d.Package, "left@1.0.0", "--ecosystem", "npm", "--json")
	var document document
	if err := json.Unmarshal([]byte(out), &document); err != nil {
		t.Fatal(err)
	}
	if code != exitWarn || document.Verdict != "WARN" || !slices.Contains(document.WarnCauses, "osv_affecting") ||
		len(document.OSV.Classification.Affecting) != 1 || document.OSV.Classification.Affecting[0].Fixed != "2.0.0" {
		t.Errorf("exit %d, document %s", code, out)
	}
}

func TestTheGateGetsItsOwnAnswerOrNone(t *testing.T) {
	d := newDesk(t)
	d.lead.ResultOut = d.write("result.json", "an older answer")
	if code, _ := d.gateNpm("fine@1.0.0"); code != exitLocalApproval {
		t.Fatalf("exit %d", code)
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(d.read("result.json")), &result); err != nil || result["gate_exit"] != float64(exitLocalApproval) {
		t.Errorf("result = %v, %v", result["gate_exit"], err)
	}
	d.lead.ResultOut = d.path("no-such-directory/result.json")
	d.gateNpm("fine@1.0.0")
	if _, err := os.Stat(d.lead.ResultOut); err == nil {
		t.Error("a result that could not be written is there")
	}
}

func TestAnAuditThatReadsNothingWritesNothing(t *testing.T) {
	d := newDesk(t)
	before := d.tree()
	for _, more := range [][]string{{"fine@1.0.0"}, {"--gate", "install"}} {
		if code, out, _ := d.run(d.Package, append(more, "--evidence-only")...); code == 0 || out != "" {
			t.Errorf("%q beside --evidence-only: exit %d, %s", more, code, out)
		}
	}
	d.give(`{"roots":[{"name":"fine","version":"1.0.0"}],"cached":[{"name":"x","version":"1.0.0"}]}`)
	if code, out, _ := d.run(d.Package, "--ecosystem", "npm", "--evidence-only"); code != 0 || !strings.Contains(out, `"cache_gap":""`) {
		t.Errorf("exit %d, %s", code, out)
	}
	if after := d.tree(); after != before {
		t.Errorf("the reading wrote:\n%s\nbefore:\n%s", after, before)
	}
}

func TestBlocklistNormalizesPythonAndPackagistNames(t *testing.T) {
	d := newDesk(t)
	d.write("config/run/blocked.json", `{"packages":{"evil-pkg":{"reason":"no"},"vendor/bad":{"reason":"no"}}}`)
	// Python package-audit: PEP 503 spellings of evil-pkg must all block.
	for _, spec := range []string{"Evil_Pkg==1.0.0", "evil.pkg==1.0.0", "EVIL--PKG==1.0.0"} {
		if code, _, errOut := d.run(d.Package, spec, "--ecosystem", "python", "--gate", "install"); code != exitBlock {
			t.Errorf("python package-audit %s: exit %d, want %d\n%s", spec, code, exitBlock, errOut)
		}
	}
	// Python private lane must also block PEP 503 spellings.
	dPriv := newDesk(t)
	dPriv.private("python", "evil-pkg")
	dPriv.write("config/run/blocked.json", `{"packages":{"evil-pkg":{"reason":"no"}}}`)
	if code, _, errOut := dPriv.run(dPriv.Package, "Evil_Pkg==1.0.0", "--ecosystem", "python", "--python-isolated", "--registry", "https://npm.example/r/simple", "--gate", "install"); code != exitBlock {
		t.Errorf("python private lane Evil_Pkg: exit %d, want %d\n%s", code, exitBlock, errOut)
	}
	// Python scanner-batch (verdict and evidence) must block Evil_Pkg and Evil.Pkg.
	d.answers["querybatch"] = `{"results":[{},{}]}`
	d.give(`{"packages":[{"name":"Evil_Pkg","version":"1.0.0"},{"name":"Evil.Pkg","version":"1.0.0"}]}`)
	if code, out, errOut := d.run(d.Batch, "--ecosystem", "python"); code != exitGO || !strings.Contains(out, `"level":"fatal"`) || !strings.Contains(out, `"Evil_Pkg"`) || !strings.Contains(out, `"Evil.Pkg"`) {
		t.Errorf("python batch verdict: exit %d out=%s err=%s", code, out, errOut)
	}
	d.answers["querybatch"] = `{"results":[{}]}`
	d.give(`{"packages":[{"name":"Evil_Pkg","version":"1.0.0"}],"blocklist_names":["Evil.Pkg"]}`)
	if code, out, errOut := d.run(d.Batch, "--ecosystem", "python", "--evidence"); code != exitGO || !strings.Contains(out, `"Evil_Pkg"`) || !strings.Contains(out, `"Evil.Pkg"`) || !strings.Contains(out, `"blocklist":[{"name"`) {
		t.Errorf("python batch evidence: exit %d out=%s err=%s", code, out, errOut)
	}
	// Normalization applies on both sides: a mixed-case entry stops its canonical spelling.
	d.write("config/run/blocked.json", `{"packages":{"Evil_Pkg":{"reason":"no"}}}`)
	if code, _, errOut := d.run(d.Package, "evil-pkg==1.0.0", "--ecosystem", "python", "--gate", "install"); code != exitBlock {
		t.Errorf("python package-audit evil-pkg against Evil_Pkg: exit %d, want %d\n%s", code, exitBlock, errOut)
	}
	// Packagist/Composer compares in lower case.
	d.write("config/run/blocked.json", `{"packages":{"vendor/bad":{"reason":"no"}}}`)
	if code, _, errOut := d.run(d.Package, "Vendor/Bad@1.0.0", "--ecosystem", "composer", "--gate", "install"); code != exitBlock {
		t.Errorf("composer package-audit Vendor/Bad: exit %d, want %d\n%s", code, exitBlock, errOut)
	}
	// npm stays exact (case-sensitive) and keeps @scope/* wildcards.
	d.write("config/run/blocked.json", `{"packages":{"evil-pkg":{"reason":"no"},"@bad/*":{"reason":"scope"}}}`)
	if code, errOut := d.gateNpm("evil_pkg@1.0.0"); code != exitLocalApproval {
		t.Errorf("npm evil_pkg should not match evil-pkg: exit %d\n%s", code, errOut)
	}
	if code, errOut := d.gateNpm("@bad/one@1.0.0"); code != exitBlock {
		t.Errorf("npm scope wildcard @bad/one: exit %d, want %d\n%s", code, exitBlock, errOut)
	}
}

func (d *desk) tree() string {
	var all []string
	for _, root := range []string{"config", "data", "cache"} {
		filepath.WalkDir(d.path(root), func(path string, _ os.DirEntry, err error) error { //nolint:errcheck
			if err == nil && !strings.Contains(path, "safe-audit.") && !strings.HasSuffix(path, "/tmp") && path != d.path("cache") {
				all = append(all, path)
			}
			return nil
		})
	}
	return strings.Join(all, "\n")
}

// answerEach answers a batch with one malware record for each package.
func answerEach(d *desk) func(io.Writer, ...string) ([]byte, error) {
	return func(_ io.Writer, args ...string) ([]byte, error) {
		d.asked = append(d.asked, args[3])
		raw, err := os.ReadFile(strings.TrimPrefix(args[len(args)-1], "@"))
		if err != nil {
			return nil, err
		}
		var request struct{ Queries []osvQuery }
		if err := json.Unmarshal(raw, &request); err != nil {
			return nil, err
		}
		var results []string
		for _, query := range request.Queries {
			results = append(results, `{"vulns":[{"id":"MAL-`+query.Package.Name+`"}]}`)
		}
		return []byte(`{"results":[` + strings.Join(results, ",") + `]}`), nil
	}
}
