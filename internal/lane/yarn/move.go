//go:build linux

package yarn

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
)

// A newer Yarn moves the lockfile of an older one to its own format, whatever
// the command. On an install it also adds settings to .yarnrc.yml that keep what
// the older one did by default. The lane judges the lockfile that comes out of
// it and publishes both files, as Yarn does; it only leaves the rest of the
// settings file as it was, where Yarn writes the whole file again.

// written reads the lockfile of the projection.
func (c *command) written(r *lane.Run) (*lockfile, *lane.Stop) {
	raw, err := lane.ReadFile(r.Plan.Lockfile)
	if err != nil {
		return nil, lane.Broken("the lockfile Yarn wrote cannot be read", breakageAbove)
	}
	lock, err := readLockfile(raw)
	if err != nil {
		return nil, unreadable(err)
	}
	return lock, nil
}

// move finishes the plan where Yarn changes the format of the lockfile, or
// holds archives of an older cache.
func (c *command) move(r *lane.Run) (*lockfile, *lane.Stop) {
	lock, stop := c.written(r)
	if stop != nil {
		return nil, stop
	}
	if c.line.verb == "install" && c.format != 0 && c.format < lock.version {
		if stop := c.settle(r); stop != nil {
			return nil, stop
		}
		if stop := c.resolve(r); stop != nil {
			return nil, stop
		}
		if lock, stop = c.written(r); stop != nil {
			return nil, stop
		}
	}
	if !lock.stale() || r.Plan.LockOnly {
		return lock, nil
	}
	if r.Plan.Frozen || c.line.verb == "focus" {
		c.collect(r, "a lockfile with checksums of an older cache of Yarn, which this command does not renew", "yarn.lock")
		return lock, c.decide(r)
	}
	// Yarn does not hold an archive of its cache to a checksum of an older one.
	// A complete install in the projection renews them.
	if said, code := c.rt.run(c.projection, yarnLimit, "install", "--mode=skip-build"); code != 0 {
		return nil, failed(r, "Yarn could not renew the checksums of the lockfile", said, code, "fix the cause Yarn printed and retry")
	}
	for _, dir := range append([]string{""}, c.dirs()...) {
		if os.RemoveAll(c.projection+"/"+dir+"/node_modules") != nil {
			return nil, lane.Broken("cannot clear the projection", "fix temporary storage and retry")
		}
	}
	if lock, stop = c.written(r); stop == nil && lock.stale() {
		stop = r.Unsupported("a lockfile whose checksums Yarn does not renew").As(lane.ProjectShape)
	}
	return lock, stop
}

// stale reports whether a package has a checksum of another cache than the one
// the lockfile is for. A package of another platform keeps the one it had: Yarn
// does not fetch it here.
func (lock *lockfile) stale() bool {
	return slices.ContainsFunc(lock.entries, func(e *entry) bool {
		key, _, has := strings.Cut(e.checksum, "/")
		return has && key != lock.cacheKey && e.conditions == ""
	})
}

// settle adds the settings of a move to the project's.
func (c *command) settle(r *lane.Run) *lane.Stop {
	added, stop := c.compatible(r)
	if stop != nil || len(added) == 0 {
		return stop
	}
	raw := c.raw[configFile]
	moved, err := extended(raw, added)
	if err != nil {
		c.collect(r, "a "+configFile+" that the lane cannot add the settings of a newer Yarn to ("+err.Error()+")", configFile)
		return c.decide(r)
	}
	if c.project.doc == nil {
		c.project.doc = map[string]any{}
	}
	maps.Copy(c.project.doc, added)
	if text, ok := added["enableScripts"].(string); ok {
		c.project.scripts = text
	}
	c.moved = moved
	c.added = sortedNames(added)
	return c.effective(r)
}

// compatible asks Yarn which settings it adds, on an empty project with a
// lockfile of the same format: the rules are Yarn's and change with it. One
// that a file or the environment sets is not added.
func (c *command) compatible(r *lane.Run) (map[string]any, *lane.Stop) {
	dir := r.Scratch + "/move"
	files := map[string]string{
		"package.json": "{}\n",
		"yarn.lock":    fmt.Sprintf("__metadata:\n  version: %d\n  cacheKey: %s\n", c.format, c.cacheKey),
		c.rt.rc:        `{"nodeLinker":"node-modules"}`,
	}
	for name, text := range files {
		if lane.WriteFile(dir+"/"+name, []byte(text)) != nil {
			return nil, lane.Broken("cannot prepare lane storage", "fix temporary storage and retry")
		}
	}
	ask := c.rt
	ask.imposed = nil
	ask.impose(c.known, map[string]string{"enableNetwork": "false", "enableProgressBars": "false", "enableTelemetry": "false", "enableTips": "false", "globalFolder": r.Scratch + "/tmp/global"})
	if said, code := ask.run(dir, askLimit, "install", "--mode=update-lockfile"); code != 0 {
		return nil, failed(r, "Yarn does not say how it moves the lockfile to its format", said, code, breakageAbove)
	}
	raw, err := lane.ReadFile(dir + "/" + c.rt.rc)
	if err != nil {
		return nil, lane.Broken("the settings Yarn wrote cannot be read", breakageAbove)
	}
	doc, err := oneDocument(raw)
	if err != nil {
		return nil, lane.Broken("the settings Yarn wrote cannot be read", "report it with safe doctor")
	}
	added := map[string]any{}
	for _, key := range doc.Keys {
		if key == "nodeLinker" || slices.Contains(c.project.keys, key) || slices.Contains(c.home.keys, key) || c.inEnvironment(key) {
			continue
		}
		value, why := expand(doc.Get(key), func(string) (string, bool) { return "", false })
		if why != "" {
			return nil, lane.Broken("the settings Yarn wrote cannot be read", "report it with safe doctor")
		}
		added[key] = value
	}
	return added, nil
}

func (c *command) inEnvironment(key string) bool {
	return slices.ContainsFunc(c.rt.gate.Host.Caller.Names(), func(name string) bool { return settingOf(name) == key })
}

var plain = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9._-]*\z`)

// extended is a settings file with more settings at its end.
func extended(raw []byte, added map[string]any) ([]byte, error) {
	var out bytes.Buffer
	out.Write(raw)
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		out.WriteString("\n")
	}
	scalar := func(value any) string {
		text := fmt.Sprint(value)
		if plain.MatchString(text) {
			return text
		}
		return fmt.Sprintf("%q", text)
	}
	for _, key := range sortedNames(added) {
		if out.Len() > 0 {
			out.WriteString("\n")
		}
		out.WriteString(key + ":")
		switch value := added[key].(type) {
		case string:
			out.WriteString(" " + scalar(value) + "\n")
		case []any:
			out.WriteString("\n")
			for _, item := range value {
				out.WriteString("  - " + scalar(item) + "\n")
			}
		default:
			return nil, fmt.Errorf("the value of %s", key)
		}
	}
	text := out.Bytes()
	if bytes.Contains(raw, []byte("\r\n")) {
		text = bytes.ReplaceAll(withoutReturns(text), []byte("\n"), []byte("\r\n"))
	}
	before, err := oneDocument(raw)
	if err != nil {
		return nil, err
	}
	after, err := oneDocument(text)
	if err != nil {
		return nil, err
	}
	if len(after.Keys) != len(before.Keys)+len(added) {
		return nil, fmt.Errorf("its settings are not one block")
	}
	return text, nil
}

// moves says what changed beside the packages.
func (c *command) moves(r *lane.Run, lock *lockfile) {
	if c.format == 0 || c.format == lock.version {
		return
	}
	r.Say("yarn.lock goes from format %d to format %d, the one of Yarn %s", c.format, lock.version, c.rt.version)
	if len(c.added) > 0 {
		r.Say("%s gets the settings Yarn adds to keep what the project had: %s", configFile, laneredact.Text(strings.Join(c.added, ", ")))
	}
}
