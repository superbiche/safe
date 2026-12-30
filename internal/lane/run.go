//go:build linux

package lane

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
)

// Manager is what one package manager does in the lane. The engine calls the
// methods in this order, and each can stop the command.
type Manager interface {
	// Tool is the command's name, and Ecosystem the one its packages are
	// audited in.
	Tool() string
	Ecosystem() string
	// Manifest is the name of the file a project declares its dependencies in,
	// and Lockfile the one the plan is written in.
	Manifest() string
	Lockfile() string
	// Covered is what to do about a form the lane does not cover, and
	// CoveredProject what a project of a covered form has, as a list of nouns.
	Covered() string
	CoveredProject() string

	// Route reads what needs no lock: the command's words, the caller's
	// environment, the manager's runtime. A command that is not the lane's
	// leaves here.
	Route(*Run) *Stop
	// Read runs under the project's lock. It copies the project's inputs,
	// checks them and the manager's effective configuration, and chooses the
	// baseline.
	Read(*Run) *Stop
	// Resolve lets the manager write a lockfile in a copy of the project, with
	// scripts off and nothing installed. r.Plan.Lockfile names it.
	Resolve(*Run) *Stop
	// Fetch puts the archive of one artifact of the plan in dir. The lane
	// checks it: a failure is a gap in the evidence, not an error.
	Fetch(r *Run, name, version, dir string)
	// Admit holds the judged plan to the rules once more, after the decision:
	// a known block outranks a source the lane does not cover.
	Admit(*Run) *Stop
	// Publication is what the project gets: the judged files, the inputs that
	// must not have changed and the frozen install to run.
	Publication(*Run) (projectlane.BindRequest, *Stop)
	// Graph reads a lockfile: the plan (r.Plan.Lockfile), the baseline or the
	// one on disk.
	Graph(r *Run, lockfile string, hosts projectlane.Hosts) (projectlane.Graph, error)
	// Releases is how the manager's registry says when it published a version.
	Releases() releases.Registry
	// Exact reports whether a version of the lockfile is one exact version.
	Exact(version string) bool
	// Again is this command with other versions of packages it was refused for:
	// its words, the manager's name first. It is nil when no command of the
	// manager asks for exactly these. Reworded does most of it.
	Again(r *Run, picks []Pick) []string
	// TreeDir is the name of the directory the manager installs in, empty for
	// one that installs nothing in the project.
	TreeDir() string
	// TreeRecord is the path in a project of the manager's own record of the
	// installed tree, empty for a manager that keeps none.
	TreeRecord() string
	// Scripts lists what the frozen install left unrun. manifest is the
	// project's own, empty when its scripts are not asked for.
	Scripts(r *Run, manifest string, request projectlane.ScriptsRequest) (projectlane.ScriptsReport, error)
	// RunScripts is the command that runs the scripts of the packages installed
	// at paths, with what the operator should know about it. truncated: there
	// are more packages than paths.
	RunScripts(paths []string, truncated bool) string
	// RunOwnScripts is the command for the project's own scripts, or for those
	// of a workspace member.
	RunOwnScripts(member string, events []string) string
	// StartupInput reports whether the command or the environment names a file
	// that the manager loads, or a place it writes to, before the lane can
	// look at it. No refusal of such a command can be answered away.
	StartupInput(*Run) bool
}

// Finisher is a manager with work left in the project once the judged tree is
// there, such as the build of the project's own package. It runs under the
// project's lock. A Stop says what failed: the judged tree stays.
type Finisher interface {
	Finish(*Run) *Stop
}

// Settler is a manager that can tell that the installed tree is already the
// one of the plan. The lane then installs nothing.
type Settler interface {
	Settled(*Run) bool
}

// Plan is what a manager established about the command.
type Plan struct {
	// Frozen: the command installs the lockfile as it is and introduces nothing
	// of its own (npm ci).
	Frozen bool
	// DryRun writes nothing; LockOnly publishes the lockfile and no tree, as
	// the option the manager has for it asked.
	DryRun, LockOnly bool
	LockOnlyOption   string
	// InstalledBy says what installs the published lockfile after a lane that
	// only judges it.
	InstalledBy string
	// Roots are the packages the command names with an exact version.
	Roots []projectlane.NamedRoot
	// Targets are the workspaces the named packages go to, "" for the root.
	Targets []string
	// Members are the workspaces of the project, and MemberManifests the
	// copies of their manifests.
	Members         []string
	MemberManifests []projectlane.MemberScriptInput
	// AgeFilter: the manager resolved the plan with a release-age filter of its
	// own, set to the operator's window.
	AgeFilter bool
	// OwnScripts: the manager would run the project's own scripts here.
	OwnScripts bool
	// Then are the words of what the command does once the judged tree is there
	// (uv run). The ordinary gate gets them, for what else they fetch.
	Then []string
	// Lockfile is the judged plan and Manifest the manifest that goes with it.
	Lockfile, Manifest string
	// Before is the copy of the lockfile on disk, empty without one.
	Before string
	// Unchanged: the command leaves every file of the project as it is. Only a
	// manager that installs elsewhere has such commands (go build).
	Unchanged bool
	// Fallback: the ordinary gate may keep the command when it introduces
	// nothing over the committed lockfile and evidence cannot be read. An
	// outage must not stop a build that gate lets through.
	Fallback bool
	// Patience is how long the command waits for the project's lock.
	Patience time.Duration
}

// Run is one command in the lane.
type Run struct {
	Gate    *gate.Gate
	Manager Manager
	// Verb is the command by its full name, for messages: install.
	Verb string
	// Project is the project's directory, without links. Route sets it.
	Project string
	Storage Storage
	// Scratch is private to this command and removed at its end.
	Scratch string
	// Config is the operator's run configuration, read once.
	Config []byte
	Policy projectlane.ReleasePolicy
	Plan   Plan

	judging  bool // a service was asked something
	causes   []cause
	base     Baseline
	private  *privtrust.View
	lock     *os.File
	decision *decision
	facts    facts
	recorded bool // the plan is kept as judged

	ctx      context.Context
	cancel   context.CancelCauseFunc
	signals  chan os.Signal
	deferred bool      // a signal waits until what runs has ended
	until    time.Time // when what still runs is ended, if ever

	concealed []string
}

// facts are what the report document says about the end of the command.
type facts struct {
	decided   bool
	settled   bool   // the project is what the command makes of it
	published string // "", tree or lockfile
	bind      []byte
	prompts   strings.Builder
	scripts   []byte
	scan      []byte
	expected  []string
	carried   map[string]string
}

// Do runs one command of a manager. verb is the command by its full name.
func Do(g *gate.Gate, m Manager, verb string) gate.LaneResult {
	r := &Run{Gate: g, Manager: m, Verb: verb}
	r.watch()
	defer r.unwatch()
	stop, ended := r.guard(r.steps)
	return r.finish(stop, ended)
}

func (r *Run) steps() *Stop {
	for _, step := range []func(*Run) *Stop{
		r.Manager.Route, (*Run).takeLock, (*Run).sayInterrupted, r.Manager.Read, r.Manager.Resolve, (*Run).judge, (*Run).publish,
	} {
		if stop := step(r); stop != nil {
			return stop
		}
		r.checkpoint()
	}
	return nil
}

// Prepare reads the operator's settings and names the places outside the
// project. A manager calls it once a command cannot leave the lane any more
// without a reason. A project inside safe's own directories, or the reverse,
// would put files in the project before anything is judged. That is no matter for
// a command that leaves the project as it is.
func (r *Run) Prepare() *Stop {
	roots, scratch := r.Gate.Host.Roots, r.Gate.Host.Scratch()
	r.Config, _ = os.ReadFile(roots.Config + "/run/config.json")
	storage, err := NewStorage(roots.Data)
	if err != nil || Physical(scratch) == "" {
		return Refuse(host.Policy, "safe's data or temporary directory cannot be made absolute", "re-run install.sh with an absolute --data-dir and --cache-dir, then retry")
	}
	r.Storage = storage
	if r.Plan.Unchanged {
		return nil
	}
	return r.apart()
}

// Move takes another project than the one Prepare was called for: a manager
// can find only later which directory the command works on.
func (r *Run) Move(project string) *Stop {
	r.Project = project
	return r.apart()
}

func (r *Run) apart() *Stop {
	root, scratch := r.Storage.Root, r.Gate.Host.Scratch()
	if Inside(root, r.Project) || Inside(r.Project, root+"/project-lane") || Inside(scratch, r.Project) || Inside(r.Project, scratch) {
		return Refuse(host.Policy, "safe's data directory or the temporary directory overlaps the project, where the lane writes nothing before publication", "run it from a project that is outside safe's data and cache directories, then retry")
	}
	return nil
}

// OpenScratch makes the command's private directory. A manager calls it once
// its cheap refusals are behind.
func (r *Run) OpenScratch() *Stop {
	dir, err := r.Gate.Host.MkdirTemp("safe-gate-project-lane.")
	if err != nil {
		return Broken("cannot allocate lane storage", "fix temporary storage and retry")
	}
	r.Scratch = dir
	r.step("scratch")
	return nil
}

// takeLock holds the project for this command: two of them would each publish
// over what the other judged.
func (r *Run) takeLock() *Stop {
	dir, err := os.OpenFile(r.Project, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return Refuse(host.Policy, "the project directory cannot be opened for locking", "retry from a readable project root")
	}
	r.lock = dir
	err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	for until := time.Now().Add(r.Plan.Patience); errors.Is(err, syscall.EWOULDBLOCK) && time.Now().Before(until); {
		time.Sleep(20 * time.Millisecond)
		r.checkpoint()
		err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	switch {
	case errors.Is(err, syscall.EWOULDBLOCK):
		return Refuse(host.Policy, "another command holds this project's lock", "wait for it to finish, then retry")
	case err != nil:
		return Broken("the project directory cannot be locked", "use a filesystem that supports locks and retry")
	}
	return nil
}

// sayInterrupted tells of a command that was killed while it published. It
// comes before anything that can refuse the command. Nothing is replayed: this
// command judges what it finds.
func (r *Run) sayInterrupted() *Stop {
	// A state directory that cannot be read is the publication's to refuse.
	names, _ := projectlane.InterruptedPublications(r.Storage.Dir("state"), r.Project)
	if len(names) > 0 {
		r.Gate.Host.Errorf("safe: a prior project-lane command was interrupted during publication; %s and %s may be newer than what is installed. Re-run %s install through safe before running project code; inspect %s in the project before removing it.",
			r.Manager.Manifest(), r.Manager.Lockfile(), r.Manager.Tool(), strings.Join(names, ", "))
	}
	return nil
}

func (r *Run) unlock() {
	if r.lock != nil {
		r.lock.Close()
		r.lock = nil
	}
}

// Private is the operator's view of the private registries, read once so that
// every check of a command follows the same one.
func (r *Run) Private() (*privtrust.View, *Stop) {
	if r.private != nil {
		return r.private, nil
	}
	view, err := privtrust.Load(privtrust.StoresForConfigRoot(r.Gate.Host.Roots.Config))
	if err != nil {
		return nil, Broken("the private-registry stores cannot be read (private-registries.json, private-follow-state.json, or follow.signers in the run configuration)",
			"repair the store files or set follow.signers to a list of fingerprints at an operator terminal, then retry")
	}
	r.private = view
	return view, nil
}

// Hosts are the hosts whose artifacts the lane binds and has evidence for.
func (r *Run) Hosts() (projectlane.Hosts, *Stop) {
	view, stop := r.Private()
	return projectlane.Hosts{Private: view}, stop
}

// Say prints one line of the lane on stderr.
func (r *Run) Say(format string, args ...any) {
	r.Gate.Host.Errorf("safe: project lane: "+format, args...)
}

// Conceal keeps values out of every text SayText prints: the credentials a
// manager hands to its install command.
func (r *Run) Conceal(values ...string) { r.concealed = append(r.concealed, values...) }

// SayText prints text safe did not write, line by line, as something a
// terminal cannot act on and without credentials.
func (r *Run) SayText(text string) {
	for _, value := range r.concealed {
		if value != "" {
			text = strings.ReplaceAll(text, value, "[credential]")
		}
	}
	for line := range strings.Lines(text) {
		if line = laneredact.Text(strings.TrimRight(line, "\n")); strings.TrimSpace(line) != "" {
			r.Gate.Host.Errorf("%s", line)
		}
	}
}

// --- signals -----------------------------------------------------------------

// interrupted is the cause a signal cancels the lane with.
type interrupted struct{ signal syscall.Signal }

func (i interrupted) Error() string { return i.signal.String() }

// halted unwinds the lane to guard. What runs is ended first, so that nothing
// of the command outlives it.
type halted struct{ signal syscall.Signal }

func (r *Run) watch() {
	r.ctx, r.cancel = context.WithCancelCause(context.Background())
	r.signals = make(chan os.Signal, 4)
	signal.Notify(r.signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for got := range r.signals {
			r.cancel(interrupted{got.(syscall.Signal)})
		}
	}()
}

func (r *Run) unwatch() {
	signal.Stop(r.signals)
	close(r.signals)
	r.cancel(nil)
}

// signalled is the signal the command got, 0 without one.
func (r *Run) signalled() syscall.Signal {
	var got interrupted
	if errors.As(context.Cause(r.ctx), &got) {
		return got.signal
	}
	return 0
}

// checkpoint ends the lane here when a signal came in.
func (r *Run) checkpoint() {
	if got := r.signalled(); got != 0 && !r.deferred {
		panic(halted{got})
	}
}

// Context is the command's cancellation context, ended by SIGINT/SIGTERM/SIGHUP.
func (r *Run) Context() context.Context {
	if r.ctx != nil {
		return r.ctx
	}
	return context.Background()
}

// Checkpoint ends the lane if a signal arrived while work outside Child ran.
func (r *Run) Checkpoint() {
	if r.ctx != nil {
		r.checkpoint()
	}
}

// guard runs a part of the lane and returns the signal that ended it.
func (r *Run) guard(part func() *Stop) (stop *Stop, ended syscall.Signal) {
	defer func() {
		switch got := recover().(type) {
		case nil:
		case halted:
			stop, ended = nil, got.signal
		default:
			panic(got)
		}
	}()
	return part(), 0
}

// bounded runs a command for at most limit and returns its status. A signal
// ends the command and then the lane, except while the lane defers it.
func (r *Run) bounded(cmd *exec.Cmd, limit time.Duration) int {
	r.checkpoint()
	halt := r.ctx.Done()
	if r.deferred {
		halt = nil
	}
	code := runLimited(cmd, r.left(limit), halt)
	r.checkpoint()
	return code
}

// Child runs a command of the manager to its end and returns its status. Its
// input and its output are the command's own.
func (r *Run) Child(cmd *exec.Cmd, limit time.Duration) int { return r.bounded(cmd, limit) }

// Beside is Child for commands that run at the same time, each in a goroutine
// of the caller. A signal ends them, and the lane once they are all back.
func (r *Run) Beside(cmd *exec.Cmd, limit time.Duration) int {
	return runLimited(cmd, r.left(limit), r.ctx.Done())
}

func (r *Run) left(limit time.Duration) time.Duration {
	if r.until.IsZero() {
		return limit
	}
	return min(limit, time.Until(r.until))
}

// Converse runs a command of the manager that asks at the terminal. It stays
// in the lane's process group, or it could not read there, and has no limit: a
// person answers.
func (r *Run) Converse(cmd *exec.Cmd) int {
	r.checkpoint()
	code := host.ExitCode(cmd.Run())
	r.checkpoint()
	return code
}
