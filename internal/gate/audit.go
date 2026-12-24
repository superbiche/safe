package gate

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/seam"
)

// Selectors are the words of a command that change what the package manager
// really installs. The auditor resolves with them or refuses: an audit of the
// default source would vouch for the wrong package.
type Selectors struct {
	DistTag string
	// Registries are the sources in the order the command gives them, since
	// npm uses the last. "@scope:registry=URL" is the source of a scope.
	// Credentials stay in them: the auditor reads the registry with them, and
	// redacts them wherever it shows or stores a source.
	Registries []string
	// Installer is the program that installs when the ecosystem does not say
	// (bun for npm packages).
	Installer                string
	ProjectDir               string
	UserConfig, GlobalConfig string
	// FindLinks: a flat directory of artifacts, not an index.
	FindLinks bool
	// PythonIsolated: the installer runs without its configuration, so the
	// words of the command are all its sources.
	PythonIsolated bool
	// UVConfigFile: the command names a whole uv configuration.
	UVConfigFile bool
}

// AddRegistry adds a source. A source named again moves to the end.
func (s *Selectors) AddRegistry(value string) {
	value = strings.TrimRight(value, "/")
	if value == "" {
		return
	}
	kept := s.Registries[:0:0]
	for _, other := range s.Registries {
		if other != value {
			kept = append(kept, other)
		}
	}
	s.Registries = append(kept, value)
}

// source is what decides where a package comes from.
func (s Selectors) source() []string {
	var args []string
	for _, option := range [][2]string{
		{"--registry", strings.Join(s.Registries, " ")}, {"--installer", s.Installer}, {"--project-dir", s.ProjectDir},
		{"--npm-userconfig", s.UserConfig}, {"--npm-globalconfig", s.GlobalConfig},
	} {
		if option[1] != "" {
			args = append(args, option[0], option[1])
		}
	}
	return args
}

func (s Selectors) audit() []string {
	var args []string
	if s.DistTag != "" {
		args = append(args, "--dist-tag", s.DistTag)
	}
	args = append(args, s.source()...)
	if s.FindLinks {
		args = append(args, "--find-links-selected")
	}
	if s.PythonIsolated {
		args = append(args, "--python-isolated")
	}
	if s.UVConfigFile {
		args = append(args, "--uv-config-file-selected")
	}
	return args
}

// What one audit can take when each of its steps uses its whole budget: a
// Socket call is tried twice, the advisory query runs once per resolved
// version and once more for the cooldown, and the other fetches share a fixed
// allowance. The leash is above that sum, so it only ends an audit that
// escaped its own limits: ending one that did not would turn "Socket is down"
// into a timeout that says nothing.
const (
	socketAttempts      = 2
	resolvedVersions    = 4
	advisoryQueryBudget = 80
	auditOverhead       = 120
	longestDeadline     = 99999
)

// Budgets are the seconds the auditor gives Socket: for a score, and for the
// first scan of a fresh release.
func (g *Gate) Budgets() (score, fresh int) {
	score = g.Host.Deadline("SAFE_AUDIT_SOCKET_TIMEOUT")
	fresh = g.Host.Deadline("SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT")
	if !g.Host.DeadlineSet("SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT") {
		if n, err := strconv.Atoi(Text(g.Config("install", "socket", "fresh_scan_budget_seconds"))); err == nil && n >= 1 && n <= longestDeadline {
			fresh = n
		}
	}
	return score, fresh
}

// Leash is the limit of an audit that asks Socket about count packages.
func (g *Gate) Leash(count int) time.Duration {
	score, fresh := g.Budgets()
	return g.AtLeast(max(count, 1)*(score+fresh)*socketAttempts + advisoryQueryBudget*(resolvedVersions+1) + auditOverhead)
}

// AtLeast is a limit of that many seconds, or the longer one the caller asked
// for. A caller never shortens it: an audit that was cut goes on with the
// evidence of an earlier one.
func (g *Gate) AtLeast(seconds int) time.Duration {
	if asked := g.Host.Deadline("SAFE_INSTALL_TIMEOUT_SECONDS"); g.Host.DeadlineSet("SAFE_INSTALL_TIMEOUT_SECONDS") {
		if _, short := seam.Value("deadline_floor"); short || asked >= seconds {
			seconds = asked
		}
	}
	return time.Duration(seconds) * time.Second
}

// Auditor prepares a command of the auditor for a step of the gate: in the
// directory of the command, with the caller's environment less the Node
// options safe does not carry. It does not start a missing auditor: ask
// AuditorMissing first.
func (g *Gate) Auditor(ctx context.Context, args ...string) *exec.Cmd {
	step := *g.Host
	step.Caller = StepEnv(g.Host.Caller)
	cmd := step.Sibling(ctx, "safe-audit", args...)
	cmd.Dir = g.Dir
	return cmd
}

// TimedOut is the status of a command Bounded had to end.
const TimedOut = 124

// Bounded runs a command for at most limit and returns its status. The command
// has a process group of its own, so that what it started ends with it. A
// signal that ends the gate ends the group first.
func Bounded(cmd *exec.Cmd, limit time.Duration) int {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(signals)
	if err := cmd.Start(); err != nil {
		return host.ExitCode(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	stop := func() {
		syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		select {
		case <-ended:
		case <-time.After(2 * time.Second):
			syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-ended
		}
		// What ignored the first signal and outlived the command.
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case err := <-ended:
		return host.ExitCode(err)
	case <-timer.C:
		stop()
		return TimedOut
	case got := <-signals:
		stop()
		// End as the caller expects a program to end on that signal.
		signal.Reset(got)
		syscall.Kill(os.Getpid(), got.(syscall.Signal))
		time.Sleep(time.Second)
		return 128 + int(got.(syscall.Signal))
	}
}

// The outcomes of the install gate, as the auditor's exit status.
const (
	NotAudited      = -1
	Clean           = 0
	Blocked         = 2
	Warned          = 10 // a finding about the package
	Outage          = 11 // only services that did not answer
	RateLimited     = 12 // only Socket's rate limit
	AskSocket       = 13 // clean, a fresh release nobody asked Socket about
	SocketPending   = 14 // clean, Socket has no score yet
	Tolerated       = 15 // a finding that a grant or a setting lets pass
	FollowedGrant   = 16 // granted on a machine this one follows
	RecordedBlock   = 17 // blocked, an override recorded here covers it
	PrivateAllowed  = 18
	PrivateDecision = 19
	BlockedGate     = 20
	FollowedInstall = 21 // installed on a machine this one follows
	LocalApproval   = 22 // this exact artifact was accepted here before
	CouldNotRun     = 30 // the auditor could not decide
)

// AuditRequest is one question about one package.
type AuditRequest struct {
	Package, Ecosystem string
	// Lockfile is where the package was resolved from, when it was.
	Lockfile string
	// SocketConsent: the operator wants the Socket check of a fresh release.
	SocketConsent bool
}

// AuditResult is the auditor's answer. Close removes its document.
type AuditResult struct {
	// Exit is the status: the outcome of the install gate, TimedOut, or the
	// way the auditor failed.
	Exit int
	Document
	// File is the document as record-installed reads it, empty without one.
	File string
}

// Close removes the document.
func (r *AuditResult) Close() {
	if r.File != "" {
		os.Remove(r.File)
	}
}

// Document is what the gate reads of a result document. A member that is
// missing or of another type is empty.
type Document struct {
	Package  string
	Versions []string
	// Source is where the auditor resolved it, in the words of its receipts.
	Source string
	Block  struct {
		Class, Detail string
		Advisories    []string
	}
	Private struct{ Decision, Detail, Hint, Extra string }
	// Allowed are the packages a private registry check let through, each
	// with the text its line in the audit log needs.
	Allowed []PrivateAllowance
}

// PrivateAllowance is one allowed package of a private registry.
type PrivateAllowance struct{ Package, Extra string }

// Target is the one exact artifact the document is about, empty when it names
// none or several.
func (d Document) Target() string {
	if d.Package == "" || len(d.Versions) != 1 || d.Versions[0] == "" {
		return ""
	}
	return d.Package + "@" + d.Versions[0]
}

// ReadDocument reads a result document. An unreadable one is empty.
func ReadDocument(file string) Document {
	var d Document
	raw, err := jsonfile.ReadRegular(file)
	if err != nil {
		return d
	}
	var doc any
	if json.Unmarshal(raw, &doc) != nil {
		return d
	}
	d.Package = Text(Member(doc, "package"))
	d.Versions, d.Source = texts(Member(doc, "resolved_versions")), Text(Member(doc, "source_identity"))
	block, private := Member(doc, "block"), Member(doc, "private_registry")
	d.Block.Class, d.Block.Detail = Text(Member(block, "class")), Text(Member(block, "detail"))
	d.Block.Advisories = texts(Member(block, "advisories"))
	d.Private.Decision, d.Private.Detail = Text(Member(private, "decision")), Text(Member(private, "detail"))
	d.Private.Hint, d.Private.Extra = Text(Member(private, "hint")), Text(Member(private, "audit_extra"))
	lines, _ := Member(doc, "private_registry_lines").([]any)
	for _, line := range lines {
		allowed := PrivateAllowance{Text(Member(line, "package")), Text(Member(line, "extra"))}
		if allowed.Package != "" && allowed.Extra != "" {
			d.Allowed = append(d.Allowed, allowed)
		}
	}
	return d
}

func texts(value any) []string {
	list, _ := value.([]any)
	var out []string
	for _, item := range list {
		text, ok := item.(string)
		if !ok {
			return nil
		}
		out = append(out, text)
	}
	return out
}

// Audit asks the auditor's install gate about one package. Its report goes to
// stderr as it comes.
func (g *Gate) Audit(request AuditRequest) *AuditResult {
	result := &AuditResult{}
	if file, err := g.Host.CreateTemp("gate-result-"); err == nil {
		result.File = file.Name()
		file.Close()
	}
	score, fresh := g.Budgets()
	var args []string
	if request.Lockfile != "" {
		args = append(args, "--artifact-lockfile", request.Lockfile)
	}
	if request.SocketConsent {
		args = append(args, "--socket-consent")
	}
	if result.File != "" {
		args = append(args, "--result-out", result.File)
	}
	op := "install"
	if g.Update {
		op = "update"
	}
	args = append(args, "--socket-budget", strconv.Itoa(score), "--fresh-budget", strconv.Itoa(fresh),
		"package-audit", request.Package, "--ecosystem", request.Ecosystem, "--gate", "install", "--op", op)
	cmd := g.Auditor(context.Background(), append(args, g.Selectors.audit()...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = g.Host.Stdin, g.Host.Stdout, g.Host.Stderr
	result.Exit = Bounded(cmd, g.Leash(1))
	if result.File != "" {
		result.Document = ReadDocument(result.File)
	}
	return result
}
