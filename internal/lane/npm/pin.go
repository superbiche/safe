//go:build linux

package npm

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/gate/npmgate"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
)

// pinLimit is for the whole question. After it there is no decision to honour,
// and the lane goes on.
const pinLimit = 10 * time.Second

// pinned reports whether the operator put this project on the one-shot route
// (safe run one-shot-project).
//
// The store is asked first: outside a pinned directory no npm runs. Then npm
// says which directory the command works on, by `npm prefix` and `npm root`
// with the command's own words: the pin counts only for that directory.
//
// Under mise exec the npm that runs is not the one that would answer, so the
// decision is not used there.
func (c *command) pinned(r *lane.Run) bool {
	if r.Gate.AuditOnly || c.at == 0 {
		return false
	}
	roots := r.Gate.Host.Roots
	store := projectlane.OneShotStore{Home: roots.Home, Config: roots.Config}
	switch store.CheckHere() {
	case projectlane.OneShotPinned:
	case projectlane.OneShotReplaced:
		r.Say("a one-shot decision names a path here, but another directory stands on it now, so it is not honoured (safe run one-shot-project list)")
		return false
	default:
		return false
	}
	scratch, err := r.Gate.Host.MkdirTemp("safe-pin.")
	if err != nil {
		return false
	}
	defer os.RemoveAll(scratch)
	until := time.Now().Add(pinLimit)
	prefix, ok := c.askWhere(r, "prefix", scratch, until)
	if !ok {
		return false
	}
	root, ok := c.askWhere(r, "root", scratch, until)
	return ok && store.VerifyAnswer(prefix, root) == projectlane.OneShotPinned
}

// askWhere asks npm one of the two questions.
func (c *command) askWhere(r *lane.Run, word, scratch string, until time.Time) (answer []byte, ok bool) {
	cmd, finish, ok := c.whereCommand(r, word, scratch)
	if !ok {
		return nil, false
	}
	defer finish()
	var out bytes.Buffer
	cmd.Stdout = &out
	if r.Child(cmd, time.Until(until)) != 0 || out.Len() > 4096 {
		return nil, false
	}
	return out.Bytes(), true
}

// whereCommand is the npm of the command with word in place of the command's
// own. npm's configuration has not been judged yet: npm must not write to the
// operator's cache or ask a registry for its own update. The first options are
// out of reach of any option of the command that takes a word.
func (c *command) whereCommand(r *lane.Run, word, scratch string) (cmd *exec.Cmd, finish func(), ok bool) {
	// The environment is the one the command would get.
	env := gate.StepEnv(r.Gate.Host.Caller)
	npmgate.DropWidening(env)
	inner := r.Gate.In("", env)
	npm, refusal := inner.FindDelegate("npm")
	if refusal != nil {
		return nil, nil, false
	}
	args := append([]string{}, c.args...)
	args[c.at-1] = word
	cmd, finish = inner.DelegateCommand(context.Background(), npm,
		append([]string{"--cache=" + scratch, "--logs-dir=" + scratch + "/_logs", noUpdateCheck}, withoutUpdateCheck(args)...)...)
	if cmd.Err != nil {
		finish()
		return nil, nil, false
	}
	return cmd, finish, true
}

const noUpdateCheck = "--update-notifier=false"

// withoutUpdateCheck turns npm's check for its own update off again after each
// word that can turn it on: npm keeps the last value of an option. There no
// other option can take the added word for its value, which could happen at the
// end of the line.
func withoutUpdateCheck(args []string) (quiet []string) {
	for i := 0; i < len(args); i++ {
		quiet = append(quiet, args[i])
		if !namesUpdateCheck(args[i]) {
			continue
		}
		if !strings.Contains(args[i], "=") && i+1 < len(args) && (args[i+1] == "true" || args[i+1] == "false") {
			i++
			quiet = append(quiet, args[i])
		}
		quiet = append(quiet, noUpdateCheck)
	}
	return quiet
}

// namesUpdateCheck: npm completes an abbreviation, and reads no- in front of a
// name as often as it is there.
func namesUpdateCheck(word string) bool {
	if !strings.HasPrefix(word, "-") {
		return false
	}
	name, _, _ := strings.Cut(strings.TrimLeft(word, "-"), "=")
	for len(name) >= 3 && strings.EqualFold(name[:3], "no-") {
		name = name[3:]
	}
	return name != "" && strings.HasPrefix("update-notifier", name)
}
