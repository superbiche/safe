//go:build linux

package yarn

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
)

// Most installs find a lockfile that is in step with the project. Yarn's answer
// is then a function of what it reads, so it is asked once: the lane records
// Yarn's description of the plan under a digest of all it was given, and a
// later install with the same digest starts no Yarn to resolve.
//
// The answer says who gets which package, and nothing of whether they are fit:
// every install reads the advisories and the blocklist again.

const recordedPlan = "plan-yarn"

// given is the digest of all that an install reads, empty when its answer is
// not one to record.
func (c *command) given(r *lane.Run) string {
	if c.line.verb != "install" || r.Plan.Before == "" {
		return ""
	}
	release, err := lane.ReadFile(c.rt.release)
	if err != nil {
		return ""
	}
	asked := struct {
		Yarn, Node, Within, Home, Project string
		Arguments, Environment            []string
		Files                             map[string]string
	}{lane.Digest(release), c.rt.node, c.within, string(c.home.over(c.project).file()), string(c.projectConfig()), c.line.arguments(), nil, map[string]string{}}
	for _, entry := range c.rt.environ() {
		// These two are new names each time.
		asked.Environment = append(asked.Environment, strings.ReplaceAll(strings.ReplaceAll(entry, c.rt.scratch, "/scratch"), c.rt.rc, "settings"))
	}
	for _, name := range c.files {
		asked.Files[name] = c.live[name]
	}
	raw, err := json.Marshal(asked)
	if err != nil {
		return ""
	}
	return lane.Digest(raw)
}

func (c *command) recall(r *lane.Run) {
	if c.asked = c.given(r); c.asked != "" {
		c.told = projectlane.ReadAnswer(r.Storage.Dir("state"), r.Project, recordedPlan, c.asked)
	}
}

// keep records an answer to an install that changed no file.
func (c *command) keep(r *lane.Run, told []byte) {
	if c.asked == "" || c.told != nil || c.moved != nil || len(c.changed) > 0 || !bytes.Equal(c.before, c.projected(r)) {
		return
	}
	// Without the record Yarn is asked again.
	_ = projectlane.RecordAnswer(r.Storage.Dir("state"), r.Project, recordedPlan, c.asked, told)
}
