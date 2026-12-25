package pkgaudit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/strictjson"
	"github.com/superbiche/safe/internal/verdict"
)

// An envelope is what safe keeps of Socket's answer: the parts a verdict is
// made of. The rest of the answer can name the operator's account, and goes
// nowhere.
type envelope struct {
	OK   bool `json:"ok"`
	Data struct {
		Self struct {
			Alerts []alert `json:"alerts"`
			Score  struct {
				Overall json.Number `json:"overall"`
			} `json:"score"`
		} `json:"self"`
	} `json:"data"`
}

type alert struct {
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Category string `json:"category"`
}

// parseEnvelope accepts only an answer whose every alert can be classed. One
// of a severity safe does not know must not count as clean.
func parseEnvelope(raw []byte) (*envelope, error) {
	if err := strictjson.ExactDocument(raw); err != nil {
		return nil, err
	}
	document, err := decode(raw)
	if err != nil {
		return nil, err
	}
	return readEnvelope(document)
}

func readEnvelope(document any) (*envelope, error) {
	self := member(document, "data", "self")
	score, isNumber := member(self, "score", "overall").(json.Number)
	alerts, isList := member(self, "alerts").([]any)
	if member(document, "ok") != true || !isNumber || !isList {
		return nil, errors.New("not a Socket score")
	}
	e := &envelope{OK: true}
	e.Data.Self.Score.Overall = score
	e.Data.Self.Alerts = []alert{}
	for _, item := range alerts {
		one := alert{text(member(item, "name")), text(member(item, "severity")), text(member(item, "category"))}
		if one.Name == "" || one.Category == "" || !slices.Contains([]string{"critical", "high", "middle", "low"}, one.Severity) {
			return nil, errors.New("an alert that cannot be classed")
		}
		e.Data.Self.Alerts = append(e.Data.Self.Alerts, one)
	}
	return e, nil
}

// class is the one word the verdict is made of, the most severe first. A
// critical alert of a category safe does not know is "unmapped", never clean:
// Socket can add a category at any time.
func (e *envelope) class() string {
	var unmapped, vulnerable, high bool
	for _, alert := range e.Data.Self.Alerts {
		switch {
		case alert.Severity == "high":
			high = true
		case alert.Severity != "critical":
		case alert.Category == "supplyChainRisk":
			return "malware"
		case alert.Category == "vulnerability":
			vulnerable = true
		default:
			unmapped = true
		}
	}
	score, err := e.Data.Self.Score.Overall.Float64()
	switch {
	case unmapped:
		return "unmapped"
	case vulnerable:
		return "critical_cve"
	case high:
		return "high"
	case err != nil || score < 70:
		return "low_score"
	}
	return "clean"
}

// A socketReading is what is known of one version. Status is "ok" with a
// result, "error" with a Reason, or why Socket was not asked: "skipped" by
// the configuration, "out_of_scope", "consent_required"; "pending" is a fresh
// release Socket has not finished.
type socketReading struct {
	Status    string
	Reason    string
	Note      string
	Available bool
	Timeout   bool
	Result    *envelope
	Cached    bool
	CacheAge  time.Duration
	Window    int
	fresh     map[string]any

	staleScore string
	staleDays  int
}

func failedReading(reason, note string) socketReading {
	return socketReading{Status: "error", Reason: reason, Note: note, Available: true, Timeout: reason == "timeout"}
}

func (r socketReading) class() string {
	if r.Result == nil {
		return ""
	}
	return r.Result.class()
}

func (r socketReading) score() string {
	if r.Result == nil {
		return ""
	}
	return r.Result.Data.Self.Score.Overall.String()
}

// document is the reading in the audit's result document.
func (r socketReading) document() map[string]any {
	d := map[string]any{"status": r.Status, "available": r.Available, "note": r.Note}
	switch r.Status {
	case "ok":
		d["note"], d["raw"], d["cached"], d["cache_age_seconds"] = nil, r.Result, r.Cached, nil
		if r.Cached {
			d["cache_age_seconds"] = int(r.CacheAge.Seconds())
		}
	case "skipped":
		d["available"] = nil
	case "consent_required":
		d["window_days"] = r.Window
	case "pending":
		d["fresh_release"] = r.fresh
	case "error":
		if r.Reason != "" {
			d["reason"] = r.Reason
		}
		if r.Timeout {
			d["timeout"] = true
		}
	}
	return d
}

func (r socketReading) evidence(window int) verdict.Socket {
	e := verdict.Socket{
		Status: r.Status, Available: r.Available, Note: r.Note, Reason: r.Reason,
		Score: r.score(), Class: r.class(), CacheStaleScore: r.staleScore, WindowDays: window,
	}
	if r.staleScore != "" {
		e.CacheStaleAgeDays = strconv.Itoa(r.staleDays)
	}
	return e
}

// asksSocket reports whether the operator's configuration has Socket judge
// an ecosystem.
func (p *policy) asksSocket(ecosystem string) bool {
	return p.socketMode != "never" && slices.Contains(p.socketFor, ecosystem)
}

const (
	unknownAge     = -1
	unknownAgeNote = "release age unknown — Socket behavioral check proposed (fail-closed)"
)

// readSocket is the reading of one exact version whose release is age days
// old. A valid cached score is always used: it asks nobody anything. Without
// one, Socket is asked about a fresh release only, and only when the operator
// said yes at the gate. An unknown age counts as fresh.
func (a *Auditor) readSocket(ecosystem, name, version string, age int) socketReading {
	own, foreign := a.cachedScore(ecosystem, name, version)
	if own.Status == "ok" {
		return own
	}
	p := a.install()
	var reading socketReading
	switch {
	case a.lead.SocketConsent || p.socketMode == "always":
		reading = a.askSocket(ecosystem, name+"@"+version, a.socketBudget())
		if reading.Status == "ok" {
			a.keepScore(ecosystem, name, version, reading.Result)
			return reading
		}
		reading.staleScore, reading.staleDays = own.staleScore, own.staleDays
	case age == unknownAge:
		reading = consent(p.window, unknownAgeNote)
	case age < p.window:
		reading = consent(p.window, fmt.Sprintf("fresh release %dd old, inside the Socket fresh window — check proposed at the gate", age))
	default:
		reading = socketReading{Status: "out_of_scope", Note: fmt.Sprintf("outside Socket scope: release %dd old, beyond install.socket.fresh_window_days=%d", age, p.window)}
	}
	if foreign.Status == "ok" && foreign.class() != "clean" {
		// A score another machine wrote is a warning, never a clearance.
		return foreign
	}
	return reading
}

func consent(window int, note string) socketReading {
	return socketReading{Status: "consent_required", Note: note, Window: window}
}

// socketBudget is how many seconds one score can take. A gate gives its own.
func (a *Auditor) socketBudget() int {
	if a.host.DeadlineSet("SAFE_AUDIT_SOCKET_TIMEOUT") {
		return a.host.Deadline("SAFE_AUDIT_SOCKET_TIMEOUT")
	}
	return 30
}

// freshBudget is the longer time a release Socket has never seen gets once:
// Socket computes its score on demand.
func (a *Auditor) freshBudget() int {
	const name = "SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT"
	if a.host.DeadlineSet(name) {
		return a.host.Deadline(name)
	}
	value := member(a.install().install, "socket", "fresh_scan_budget_seconds")
	written := text(value)
	if number, ok := value.(json.Number); ok {
		written = number.String()
	}
	if seconds, err := strconv.Atoi(written); err == nil && seconds > 0 && seconds < 100000 {
		return seconds
	}
	return 90
}

// retryFresh asks once more, with the longer time, about a fresh release whose
// score did not come in time. A release that still has none is pending: Socket
// works, the data is not there yet.
func (a *Auditor) retryFresh(ecosystem, name, version string, age int) socketReading {
	budget := a.freshBudget()
	reading := a.askSocket(ecosystem, name+"@"+version, budget)
	if reading.Status == "ok" {
		a.keepScore(ecosystem, name, version, reading.Result)
	}
	if !reading.Timeout {
		return reading
	}
	return socketReading{
		Status: "pending", Available: true, Note: "Socket scan not yet complete for fresh release " + version,
		fresh: map[string]any{"version": version, "age_days": age, "timeout_seconds": budget},
	}
}

// askSocket has the Socket tool score a package.
func (a *Auditor) askSocket(ecosystem, spec string, budget int) socketReading {
	if ecosystem == "java" {
		return socketReading{Status: "skipped", Note: "Socket has no Maven tier"}
	}
	out, failed := a.runSocket(budget, "package", "score", purlType(ecosystem), spec, "--json")
	if failed.Status != "" {
		return failed
	}
	result, err := parseEnvelope(out)
	if err != nil {
		return failedReading("malformed", "socket returned an unrecognized result shape")
	}
	return socketReading{Status: "ok", Available: true, Result: result}
}

// runSocket runs the Socket tool and gives what it printed. failed has a
// status when there is nothing to read. The tool runs as the operator: with
// the operator's own login, never a token the caller gives, since a wrong one
// would turn the score into an outage. The login reaches it through its
// environment alone.
func (a *Auditor) runSocket(seconds int, args ...string) (out []byte, failed socketReading) {
	tool := a.tools.Resolve("socket")
	if tool == "" {
		return nil, socketReading{Status: "error", Note: "socket CLI not available"}
	}
	words := append([]string{tool}, args...)
	mapping := a.host.Roots.Home + "/.config/setup-new-machines/bw-env.d/socket.env"
	if isFile(mapping) {
		helper := a.tools.Resolve("bw-env-run")
		if a.readOnly {
			// This reading asks nothing of the caller, its PATH included.
			helper = ""
			for _, dir := range a.tools.Dirs {
				if path := dir + "/bw-env-run"; host.Executable(path) {
					helper = path
					break
				}
			}
			if helper == "" {
				return nil, failedReading("helper", "socket credential helper not found in the operator's locations")
			}
		}
		if helper != "" {
			words = append([]string{helper, "--file", mapping, "--"}, words...)
		}
	}
	ctx, cancel := context.WithTimeout(a.ctx, time.Duration(seconds)*time.Second)
	defer cancel()
	// No terminal: a tool that asks for a password must fail, not wait.
	cmd := a.tools.Probed(ctx, words[0], words[1:]...)
	var said, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &said, &errOut
	err := runLimited(cmd)
	switch {
	case ctx.Err() != nil, host.ExitCode(err) == 124, host.ExitCode(err) == 137:
		return nil, failedReading("timeout", fmt.Sprintf("socket score timed out after %ds", seconds))
	case err != nil:
		return nil, socketFailure(said.Bytes(), errOut.String())
	}
	return said.Bytes(), socketReading{}
}

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// socketFailure gives a failure one of safe's own words. The text of the
// provider can hold the operator's account, and is dropped here.
func socketFailure(out []byte, errOut string) socketReading {
	answer, _ := decode(out)
	said := text(member(answer, "message")) + " " + text(member(answer, "cause")) + " "
	if member(answer, "ok") == false && member(answer, "message") == "Input error" &&
		strings.Contains(strings.ToLower(text(member(answer, "data"))), "socket login") {
		said += "token "
	}
	said = strings.ToLower(strings.ReplaceAll(said+errOut, "\n", " "))
	contains := func(parts ...string) bool {
		return slices.ContainsFunc(parts, func(part string) bool { return strings.Contains(said, part) })
	}
	switch {
	// The limit comes first: its text never speaks of a login.
	case contains("too many requests", " 429", "(429)", "rate limit"):
		return failedReading("rate_limited", "socket rate-limited")
	case contains("unauthorized", " 401", "(401)", "token", "api key"):
		return failedReading("auth", "socket authentication required")
	case contains("not found", " 404", "(404)"):
		return failedReading("not_found", "socket has no record of this package version")
	}
	return failedReading("error", "socket command failed")
}

var plainScore = regexp.MustCompile(`\A[0-9]+([.][0-9]+)?\z`)
