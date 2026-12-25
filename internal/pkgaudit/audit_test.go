package pkgaudit

import (
	"encoding/json"
	"errors"
	"io"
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
	d.run(d.Package, "fine@1.0.0", "--ecosystem", "npm", "--evidence-only")
	d.give(`{"roots":[{"name":"fine","version":"1.0.0"}],"cached":[{"name":"x","version":"1.0.0"}]}`)
	if code, out, _ := d.run(d.Package, "--ecosystem", "npm", "--evidence-only"); code != 0 || !strings.Contains(out, `"cache_gap":""`) {
		t.Errorf("exit %d, %s", code, out)
	}
	if after := d.tree(); after != before {
		t.Errorf("the reading wrote:\n%s\nbefore:\n%s", after, before)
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
