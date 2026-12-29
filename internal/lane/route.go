//go:build linux

package lane

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/laneredact"
)

// A command the lane cannot judge ends in one of three ways:
//
//   - the ordinary gate takes it, after one line that says why and that the
//     closure is not judged. That needs a project shape that is established:
//     committed at the head of the git work tree and unchanged since. The
//     operator's standing decision for the project, or their answer at the
//     terminal, does the same;
//   - it is refused, with the cause and the way out: a word of the command, a
//     variable of the environment, or the same shape in uncommitted changes.
//     Neither a flag nor an uncommitted change can choose the weaker route;
//   - the package manager knows no such command, and says so itself.
//
// A manager collects the causes it finds and goes on with its other checks:
// Decide comes after all of them, so that a committed cause cannot hide a
// setting that is refused on every project.

// cause is a shape of the project the lane does not cover, and the files of
// the project it comes from.
type cause struct {
	text  string
	files []string
	// changed is a file outside those that Decide compares, which a manager
	// found to differ from the committed one.
	changed string
}

// Collect notes a cause. files are relative to the project.
func (r *Run) Collect(text string, files ...string) {
	for _, c := range r.causes {
		if c.text == text && slices.Equal(c.files, files) {
			return
		}
	}
	r.causes = append(r.causes, cause{text: text, files: files})
}

// CollectChanged notes a cause that an uncommitted change brings, in a file
// that the manager compared with the committed one itself.
func (r *Run) CollectChanged(text, file string) {
	r.causes = append(r.causes, cause{text: text, changed: file})
}

// Decide ends the routing of the causes collected so far: nil without any.
// snapshot is the directory of the copies the causes were read from, and
// loaded names the files a manager loads settings from: what such a file holds
// is in doubt, so a cause from one is never answered away.
func (r *Run) Decide(snapshot string, loaded ...string) *Stop {
	if len(r.causes) == 0 {
		return nil
	}
	fromSettings := slices.ContainsFunc(r.causes, func(c cause) bool {
		return slices.ContainsFunc(c.files, func(file string) bool { return slices.Contains(loaded, file) })
	})
	var reasons []string
	for _, c := range r.causes {
		var whys []string
		for _, file := range c.files {
			whys = append(whys, r.unestablished(snapshot, file))
		}
		if c.changed != "" {
			whys = append(whys, c.changed+onlyUncommitted)
		}
		for _, why := range whys {
			if why == "" {
				continue
			}
			stop := Refusef(host.Policy, "commit the change, or put the project in a form the lane covers ("+r.Manager.CoveredProject()+"), then retry",
				"%s is not covered by the project lane, and %s, so there is no established state to route it by", c.text, why)
			if !fromSettings {
				stop.As(ProjectShape)
			}
			return stop
		}
		reasons = append(reasons, c.text)
	}
	return r.OneShot(strings.Join(reasons, "; "))
}

// Standing is Decide for a refusal that comes before the other checks: about
// the project as it stands, never about a word of the command, a variable or a
// change that is not committed. files are those it comes from, besides the
// manifest and the lockfile. above are directories above the project whose
// manifest it comes from as well.
func (r *Run) Standing(stop *Stop, files []string, above ...string) *Stop {
	if r.judging || r.Manager.StartupInput(r) {
		return stop
	}
	if r.unsettled(files) != "" {
		return stop
	}
	for _, dir := range above {
		if r.unestablishedIn(dir, dir, r.Manager.Manifest()) != "" {
			return stop
		}
	}
	return r.OneShot(strings.TrimSuffix(stop.Stake, notCovered))
}

// unsettled is unestablished for the manifest, the lockfile and these files, as
// they are on the disk.
func (r *Run) unsettled(files []string) string {
	for _, file := range append([]string{r.Manager.Manifest(), r.Manager.Lockfile()}, files...) {
		if why := r.unestablished(r.Project, file); why != "" {
			return why
		}
	}
	return ""
}

const onlyUncommitted = " differs from the committed one: it exists only in uncommitted changes"

// unestablished says why a file is not what the head commit holds, and nothing
// when it is, or when neither has it.
func (r *Run) unestablished(snapshot, file string) string {
	return r.unestablishedIn(r.Project, snapshot, file)
}

func (r *Run) unestablishedIn(dir, snapshot, file string) string {
	disk, diskErr := os.ReadFile(filepath.Join(snapshot, file))
	if os.IsNotExist(diskErr) && Exists(filepath.Join(dir, file)) {
		return file + " was not among the files read for this command"
	}
	committed, err := ReadCommitted(r.Gate.Host, dir, file)
	switch {
	case err != nil:
		return fmt.Sprintf("the committed %s cannot be read (%v)", file, err)
	case !committed.Repository:
		return fmt.Sprintf("the project is not in a git work tree, so no state of %s is established", file)
	case committed.Found && diskErr == nil && bytes.Equal(committed.Raw, disk), !committed.Found && os.IsNotExist(diskErr):
		return ""
	case committed.Found:
		return file + onlyUncommitted
	}
	return file + " is not committed: it exists only in uncommitted changes"
}

// OutOfReach ends a command for something of the machine or of the project's
// directory that the lane cannot follow: a wrapper in place of the manager, a
// linked tree. An established project keeps the ordinary gate then, as with a
// shape of its own files; one with uncommitted changes to its manifest, its
// lockfile or one of the files that the cause lies in is refused.
func (r *Run) OutOfReach(what string, files ...string) *Stop {
	if why := r.unsettled(files); why != "" {
		stop := r.Unsupported(what).As(ManagerCapability)
		stop.Stake += ", and " + laneredact.Text(why)
		return stop
	}
	return r.OneShot(what)
}

// OneShot gives the command to the ordinary gate and says why.
func (r *Run) OneShot(reason string) *Stop {
	r.Gate.Host.Errorf("safe: project lane: %s %s [lane: one-shot, %s] — the closure is not judged on this route", r.Manager.Tool(), r.Verb, laneredact.Text(reason))
	return &Stop{Route: HandOver}
}

// confirmable reports whether the operator can answer a refusal by running
// this one command on the one-shot route.
func (r *Run) confirmable(stop *Stop) bool {
	return !r.judging && stop.Kind != "" && !r.Manager.StartupInput(r)
}

// conclude prints the last line of a refusal, or puts the one question of the
// one-shot route. The lock and the scratch directory are free by then.
func (r *Run) conclude(stop *Stop) *Stop {
	h, confirmable := r.Gate.Host, r.confirmable(stop)
	if confirmable && h.OperatorTerminal() {
		h.Printf("safe: the project lane cannot judge this command: %s — not a package finding.\n"+
			"safe: running it on the one-shot route (the ordinary gate) does not judge the closure: only what that gate judges.\n", stop.Stake)
		switch r.ask("safe: run this command on the one-shot route? [y/N] ") {
		case yes:
			return r.OneShot("confirmed at the operator's terminal: " + stop.Stake)
		case unanswered:
			stop = Refuse(host.Operator, unreadAnswer+" (the refusal stands: "+stop.Stake+")", "run the command again at a terminal")
			confirmable = false
		}
	}
	if stop.Line != "" {
		h.Errorf("%s", stop.Line)
		return stop
	}
	todo := stop.Todo
	if confirmable {
		todo += "; at their terminal the operator can confirm running this one command on the one-shot route"
	}
	h.Errorf("safe: BLOCKED %s %s [lane: project] — %s; %s; details: safe explain", r.Manager.Tool(), r.Verb, stop.Stake, todo)
	return stop
}

// StartedElsewhere refuses a command that another program (corepack) starts
// after the gate: what the lane judged would bind nothing there.
func (r *Run) StartedElsewhere() *Stop {
	tool, via := r.Manager.Tool(), r.Gate.Via
	return Refuse(host.Policy, via+" "+tool+" "+r.Verb+" is not covered by the project lane: "+via+" would run the original command after an audit that binds nothing",
		"run "+tool+" in the project directory instead (the lane follows the release the project pins), then retry").As(CommandForm)
}
