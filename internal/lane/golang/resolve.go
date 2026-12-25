//go:build linux

package golang

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
)

// Resolve makes the plan: the files as they are for a build, or the ones that
// go writes beside the project for a command that changes them.
func (c *command) Resolve(r *lane.Run) *lane.Stop {
	r.Plan.Lockfile = r.Scratch + "/plan.json"
	var stop *lane.Stop
	switch {
	case c.line.changes():
		stop = c.project(r)
	default:
		if lane.Copy(r.Plan.Before, r.Plan.Lockfile) != nil {
			return lane.Broken("cannot prepare the plan", "fix temporary storage and retry")
		}
		if c.workFile != "" && c.vendor == "" {
			stop = c.lead(r)
		}
		if stop == nil && c.vendor == "" {
			stop = c.resolveUnhashed(r)
		}
	}
	if stop != nil {
		return stop
	}
	raw, err := lane.ReadFile(r.Plan.Lockfile)
	if err != nil {
		return lane.Broken("the plan cannot be read back", "fix temporary storage and retry")
	}
	d, err := readDocument(raw)
	if err != nil {
		return lane.Broken("the plan cannot be read back", "fix temporary storage and retry")
	}
	plan, err := d.read()
	if err != nil {
		return lane.Refuse(host.Policy, "the go.mod or go.sum of the plan cannot be read ("+err.Error()+")", "retry, and report it with safe doctor if it repeats")
	}
	if !c.line.changes() && len(plan.unhashed) > 0 {
		var missing []string
		for _, f := range plan.unhashed {
			missing = append(missing, f.path+"@"+f.version)
		}
		return lane.Refuse(host.Policy, "go could not establish a content hash for "+c.names(missing), "run go mod tidy or go mod download to populate go.sum and retry")
	}
	plan.modules = append(plan.modules, c.led...)
	c.roots(r, plan)
	return c.outside(r, plan)
}

// resolveUnhashed works out content hashes in a scratch copy for required
// modules that go.sum omits and for named "go mod download" targets absent
// from go.sum. The project's own files stay untouched.
func (c *command) resolveUnhashed(r *lane.Run) *lane.Stop {
	raw, err := lane.ReadFile(r.Plan.Lockfile)
	if err != nil {
		return lane.Broken("the plan cannot be read back", "fix temporary storage and retry")
	}
	d, err := readDocument(raw)
	if err != nil {
		return lane.Broken("the plan cannot be read back", "fix temporary storage and retry")
	}
	before, err := d.read()
	if err != nil {
		return lane.Refuse(host.Policy, "the go.mod or go.sum of the plan cannot be read ("+err.Error()+")", "retry, and report it with safe doctor if it repeats")
	}
	if len(before.unhashed) == 0 && !c.unhashedDownload(before) {
		return nil
	}
	sums := map[module]string{}
	for _, m := range d.Mods {
		if err := readSums([]byte(m.Sum), sums); err != nil {
			return lane.Refuse(host.Policy, "go.sum cannot be read ("+err.Error()+")", "fix go.sum and retry")
		}
	}
	var added strings.Builder
	record := func(m module, h string) {
		if h == "" || sums[m] != "" {
			return
		}
		sums[m] = h
		added.WriteString(m.path + " " + m.version + " " + h + "\n")
	}
	if c.workFile == "" {
		planDir := r.Scratch + "/plan/"
		for _, pair := range [][2]string{{c.modules[0].mod, "go.mod"}, {c.modules[0].sum, "go.sum"}} {
			if !lane.Exists(pair[0]) {
				continue
			}
			if lane.Copy(pair[0], planDir+pair[1]) != nil {
				return lane.Broken("cannot copy "+pair[1], "verify the project files and retry")
			}
		}
		args := []string{"mod", "download", "-json", "-modfile=" + planDir + "go.mod"}
		if c.line.verb == "mod download" && len(c.line.named) > 0 {
			args = append(args, c.line.named...)
		}
		out, said, code := c.run(r, c.dir, c.environment(r.Storage.Dir("go-modules"), []string{proxyOf(c.env.GOMODCACHE)}), args...)
		entries, entryErrs := decodeDownloads(out)
		said = append(said, entryErrs...)
		if code != 0 {
			if c.env.GOTOOLCHAIN != "local" && bytes.Contains(said, []byte("GOTOOLCHAIN=local")) {
				return c.unread(r, "it needs another version of Go than the one installed, which go would fetch", c.modules[0].mod)
			}
			return failed(r, "go could not work out the modules", said, code, "fix the cause go printed and retry")
		}
		for m, h := range entries {
			record(m, h)
		}
	} else {
		// Move any unhashed modules that c.lead already hashed into the plan
		// document so they are judged as introduced rather than baseline.
		remaining := make([]found, 0, len(before.unhashed))
		kept := make([]found, 0, len(c.led))
		ledSum := map[module]string{}
		for _, f := range c.led {
			if f.hash != "" && slices.ContainsFunc(before.unhashed, func(u found) bool { return u.module == f.module }) {
				ledSum[f.module] = f.hash
				continue
			}
			kept = append(kept, f)
		}
		c.led = kept
		for _, f := range before.unhashed {
			if h := ledSum[f.module]; h != "" {
				record(f.module, h)
				continue
			}
			remaining = append(remaining, f)
		}
		if len(remaining) > 0 {
			neutral := r.Scratch + "/neutral"
			if os.MkdirAll(neutral, 0o700) != nil {
				return lane.Broken("cannot prepare the download", "fix temporary storage and retry")
			}
			args := []string{"mod", "download", "-json"}
			for _, f := range remaining {
				args = append(args, f.path+"@"+f.version)
			}
			out, said, code := c.run(r, neutral, c.environment(r.Storage.Dir("go-modules"), []string{proxyOf(c.env.GOMODCACHE)}), args...)
			entries, entryErrs := decodeDownloads(out)
			said = append(said, entryErrs...)
			if code != 0 {
				return failed(r, "go could not work out the modules", said, code, "fix the cause go printed and retry")
			}
			for m, h := range entries {
				record(m, h)
			}
		}
	}
	if added.Len() == 0 {
		return nil
	}
	if d.Mods[0].Sum != "" && !strings.HasSuffix(d.Mods[0].Sum, "\n") {
		d.Mods[0].Sum += "\n"
	}
	d.Mods[0].Sum += added.String()
	updated, err := json.Marshal(d)
	if err != nil || lane.WriteFile(r.Plan.Lockfile, updated) != nil {
		return lane.Broken("cannot write the plan", "fix temporary storage and retry")
	}
	return nil
}

func decodeDownloads(out []byte) (fetched map[module]string, errs []byte) {
	fetched = map[module]string{}
	for decoder := json.NewDecoder(strings.NewReader(string(out))); decoder.More(); {
		var entry struct{ Path, Version, Sum, Error string }
		if decoder.Decode(&entry) != nil {
			break
		}
		if entry.Error != "" {
			errs = append(errs, entry.Error...)
			errs = append(errs, '\n')
			continue
		}
		if entry.Path != "" && entry.Version != "" && entry.Sum != "" {
			fetched[module{entry.Path, entry.Version}] = entry.Sum
		}
	}
	return fetched, errs
}

// project runs the command with other files in place of go.mod and go.sum.
func (c *command) project(r *lane.Run) *lane.Stop {
	was, plan := r.Scratch+"/was/", r.Scratch+"/plan/"
	for _, pair := range [][2]string{{c.modules[0].mod, "go.mod"}, {c.modules[0].sum, "go.sum"}} {
		if !lane.Exists(pair[0]) {
			continue
		}
		if lane.Copy(pair[0], was+pair[1]) != nil || lane.Copy(was+pair[1], plan+pair[1]) != nil {
			return lane.Broken("cannot copy "+pair[1], "verify the project files and retry")
		}
	}
	args := append(strings.Fields(c.line.verb), "-modfile="+plan+"go.mod")
	switch c.line.verb {
	case "get", "mod tidy":
		args = append(args, withoutFiles(c.line.after)...)
	default:
		args = append([]string{"list", "-mod=mod", "-deps", "-e", "-f", "{{.ImportPath}}"}, args[1:]...)
		if c.line.verb == "test" || c.line.verb == "vet" {
			args = append(args, "-test")
		}
		if c.line.tags != "" {
			args = append(args, "-tags="+c.line.tags)
		}
		named := c.line.named
		if c.line.verb == "run" {
			named = named[:1+len(goFiles(named[1:]))]
		}
		if len(goFiles(named)) == 0 || len(goFiles(named)) == len(named) {
			args = append(append(args, "--"), named...)
		}
	}
	// What -mod=mod changes is what go would change: the operator's settings
	// decide where modules come from, never what a module's hash is.
	out, said, code := c.run(r, c.dir, c.environment(r.Storage.Dir("go-modules"), c.offline()), args...)
	if code != 0 {
		if c.env.GOTOOLCHAIN != "local" && bytes.Contains(said, []byte("GOTOOLCHAIN=local")) {
			return c.unread(r, "it needs another version of Go than the one installed, which go would fetch", c.modules[0].mod)
		}
		return failed(r, "go could not work out the modules", said, code, "fix the cause go printed and retry")
	}
	if c.line.verb == "get" || c.line.verb == "mod tidy" {
		c.said = append(said, out...)
	}
	file := func(dir, name string) (lane.Committed, error) {
		switch dir + "/" + name {
		case c.modules[0].mod:
			return lane.FromDisk(r.Scratch+"/plan", "go.mod")
		case c.modules[0].sum:
			return lane.FromDisk(r.Scratch+"/plan", "go.sum")
		}
		return lane.Committed{}, errors.New("another file than go.mod and go.sum")
	}
	planned, err := c.Document(file)
	if err == nil && planned.Found {
		err = lane.WriteFile(r.Plan.Lockfile, planned.Raw)
	}
	if err != nil || !planned.Found {
		return lane.Refuse(host.Policy, "the go.mod that go wrote for the plan cannot be read", "retry, and report it with safe doctor if it repeats")
	}
	if disk, err := lane.ReadFile(r.Plan.Before); err == nil && bytes.Equal(disk, planned.Raw) && c.judged() {
		r.SayText(string(c.said))
		c.ready = true
		return &lane.Stop{Route: lane.HandOver}
	}
	return nil
}

func goFiles(named []string) (files []string) {
	for _, word := range named {
		if !strings.HasSuffix(word, ".go") {
			break
		}
		files = append(files, word)
	}
	return files
}

// withoutFiles leaves out the flags the lane sets itself.
func withoutFiles(args []string) (rest []string) {
	for i := 0; i < len(args); i++ {
		word := args[i]
		if word == "--" || len(word) < 2 || word[0] != '-' {
			return append(rest, args[i:]...)
		}
		name, _, attached, ok := flagParts(word)
		if !ok {
			rest = append(rest, word)
			continue
		}
		if name == "-modfile" || name == "-modcacherw" || name == "-mod" {
			if !attached && name != "-modcacherw" {
				i++
			}
			continue
		}
		rest = append(rest, word)
		if !attached && slices.Contains(valueFlags, name) && i+1 < len(args) {
			i++
			rest = append(rest, args[i])
		}
	}
	return rest
}

// offline is the user's module cache as a proxy, when the operator allows no
// other source.
func (c *command) offline() []string {
	if c.env.GOPROXY == "off" {
		return []string{proxyOf(c.env.GOMODCACHE)}
	}
	return nil
}

// proxyOf is the address of a module cache as a source of modules.
func proxyOf(cache string) string {
	return (&url.URL{Scheme: "file", Path: cache + "/cache/download"}).String()
}

// lead finds the modules a workspace leads to that no go.sum of its modules
// names. go adds the hash of such a module to go.work.sum while it builds, so
// nothing else says that it is about to fetch one.
func (c *command) lead(r *lane.Run) *lane.Stop {
	raw, err := lane.ReadFile(c.workFile)
	if err != nil {
		return lane.Broken("go.work cannot be read", "verify the file and retry")
	}
	work, err := readModfile(raw)
	if err != nil {
		return c.unread(r, err.Error(), c.workFile)
	}
	var out strings.Builder
	out.WriteString("go " + work.goVersion + "\n")
	for _, m := range c.modules {
		out.WriteString("use " + strconv.Quote(m.dir) + "\n")
	}
	for _, rule := range work.replaces {
		if rule.local() && rule.with.path[0] != '/' {
			rule.with.path = c.root + "/" + rule.with.path
		}
		out.WriteString("replace " + rule.old.quoted() + " => " + rule.with.quoted() + "\n")
	}
	scratch := r.Scratch + "/work/"
	err = lane.WriteFile(scratch+"go.work", []byte(out.String()))
	if err == nil && lane.Regular(c.workFile+".sum") {
		err = lane.Copy(c.workFile+".sum", scratch+"go.work.sum")
	}
	if err != nil {
		return lane.Broken("cannot copy the workspace", "fix temporary storage and retry")
	}
	const each = `{{with .Module}}{{if not .Main}}{{with .Replace}}{{.Path}} {{.Version}}{{else}}{{.Path}} {{.Version}}{{end}}{{end}}{{end}}`
	args := []string{"list", "-deps", "-test", "-e", "-f", each}
	if c.line.tags != "" {
		args = append(args, "-tags="+c.line.tags)
	}
	listed, said, code := c.run(r, c.modules[0].dir, c.environment(r.Storage.Dir("go-modules"), []string{proxyOf(c.env.GOMODCACHE)}, "GOWORK="+scratch+"go.work"), append(args, "all")...)
	if code != 0 {
		failed(r, "", said, code, "")
		return c.unread(r, "go could not list the modules of the workspace", c.modules[0].mod)
	}
	d, err := lane.ReadFile(r.Plan.Before)
	if err != nil {
		return lane.Broken("the plan cannot be read back", "fix temporary storage and retry")
	}
	doc, _ := readDocument(d)
	known, _ := doc.read()
	sums := map[module]string{}
	if raw, err := lane.ReadFile(scratch + "go.work.sum"); err == nil {
		if err := readSums(raw, sums); err != nil {
			return c.unread(r, "go.work.sum: "+err.Error(), c.workFile)
		}
	}
	seen := map[module]bool{}
	for _, f := range known.modules {
		seen[f.module] = true
	}
	for line := range strings.Lines(string(listed)) {
		words := strings.Fields(line)
		if len(words) != 2 {
			continue
		}
		m := module{words[0], words[1]}
		if !seen[m] {
			seen[m] = true
			c.led = append(c.led, found{module: m, hash: sums[m]})
		}
	}
	return nil
}

// roots are the modules the command names, at the version of the plan.
func (c *command) roots(r *lane.Run, plan contents) {
	if c.line.verb != "get" {
		return
	}
	for _, word := range c.line.named {
		path, query, _ := strings.Cut(word, "@")
		path = strings.TrimSuffix(path, "/...")
		if isLocal(word) || query == "none" {
			continue
		}
		best := found{}
		for _, f := range plan.modules {
			if (path == f.path || strings.HasPrefix(path, f.path+"/")) && len(f.path) > len(best.path) {
				best = f
			}
		}
		root := projectlane.NamedRoot{Name: best.path, Version: best.version}
		if best.path != "" && !slices.Contains(r.Plan.Roots, root) {
			r.Plan.Roots = append(r.Plan.Roots, root)
		}
	}
}

// outside says which modules of the plan have no public record, and refuses
// one that only the environment of this command takes out of it.
func (c *command) outside(r *lane.Run, plan contents) *lane.Stop {
	var unlisted, claimed []string
	why := map[string]bool{}
	for _, f := range plan.modules {
		if _, apart := c.origin(f.path); apart {
			unlisted = append(unlisted, f.path+"@"+f.version)
			continue
		}
		if m := c.view.Match(ecosystem, f.path); m.Lane != "none" {
			if m.Lane == "private" {
				if ok, reason := c.routed(m.Namespace[0], m.Origin); !ok && !why[reason] {
					why[reason] = true
					r.Say("%s: set GOPROXY=%s,https://proxy.golang.org,direct and GONOSUMDB to the module prefix, not GOPRIVATE", laneredact.Text(reason), laneredact.Text(m.Origin))
				}
			}
			continue
		}
		if privtrust.MatchPrefixPatterns(c.env.GONOSUMDB, f.path) {
			claimed = append(claimed, f.path+"@"+f.version)
		}
	}
	if len(claimed) > 0 {
		return lane.Refuse(host.Policy, "only the environment of this command (GOPRIVATE or GONOSUMDB) takes "+c.names(claimed)+" out of the public checksum database, so nothing says whose code that is",
			"have the operator say it once: go env -w GOPRIVATE=<the module prefix>, or safe run private-registry add for a registry; then retry").As(lane.CommandForm)
	}
	if len(unlisted) > 0 {
		r.Say("private by the Go configuration, so held to go.sum alone and to no public advisory: %s", c.names(unlisted))
	}
	return nil
}

// proxyRecords reads when a version was published. The module proxy says what
// the author wrote as the date of the commit: a date in the past proves
// nothing, and one of the last days still keeps a version back.
var proxyRecords = releases.Registry{
	Nameless: true,
	Path:     func(name, version string) string { return "/" + escape(name) + "/@v/" + escape(version) + ".info" },
	Parse: func(r io.Reader, wanted []string) (releases.Document, error) {
		doc := releases.Document{Times: map[string]string{}, Listed: map[string]bool{}}
		raw, err := io.ReadAll(r)
		if err != nil {
			return doc, err
		}
		var info struct{ Version, Time string }
		if json.Unmarshal(raw, &info) != nil || info.Version == "" {
			return doc, errors.New("not the record of one version")
		}
		if slices.Contains(wanted, info.Version) {
			doc.Listed[info.Version] = true
			if info.Time != "" {
				doc.Times[info.Version] = info.Time
			}
		}
		return doc, nil
	},
	ListPath: func(name string) string { return "/" + escape(name) + "/@v/list" },
	List: func(r io.Reader) (releases.Document, error) {
		doc := releases.Document{Listed: map[string]bool{}}
		raw, err := io.ReadAll(r)
		for _, version := range strings.Fields(string(raw)) {
			doc.Listed[version] = true
		}
		return doc, err
	},
}

// maxDiagnostic is how many of go's lines a failure shows.
const maxDiagnostic = 40

// failed shows the end of what go said and stops with its status.
func failed(r *lane.Run, what string, said []byte, code int, todo string) *lane.Stop {
	var lines []string
	for line := range strings.Lines(string(said)) {
		if text := laneredact.Text(strings.TrimRight(line, "\r\n")); strings.TrimSpace(text) != "" && !strings.HasPrefix(text, "go: downloading ") {
			lines = append(lines, text)
		}
	}
	for _, line := range lines[max(0, len(lines)-maxDiagnostic):] {
		r.Gate.Host.Errorf("%s", line)
	}
	where := "go's own output is above"
	if len(lines) == 0 {
		where = "go printed nothing"
	}
	return lane.Refuse(code, what+" (go exit "+strconv.Itoa(code)+"); "+where, todo)
}
