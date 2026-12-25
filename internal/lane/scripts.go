//go:build linux

package lane

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/projectlane"
)

// The lane installs with scripts off. After a publication it tells the operator
// which install-time scripts did not run, from the judged lockfile and the tree
// on disk only, never from the package manager's messages. A report that cannot
// be read says so: it is never an empty section.

// previousTree is the record of the tree a command replaces, read before the
// replacement: what the command introduced is told against it.
type previousTree struct {
	raw        []byte
	unreadable bool
}

const maxTreeRecord = 64 << 20

// readPreviousTree returns nil without a record, and for a frozen install,
// which builds a whole new tree.
func (r *Run) readPreviousTree() *previousTree {
	record := r.Manager.TreeRecord()
	if r.Plan.Frozen || record == "" || !Exists(filepath.Join(r.Project, record)) {
		return nil
	}
	path := filepath.Join(r.Project, record)
	if dir := filepath.Dir(path); Physical(dir) != dir {
		return &previousTree{unreadable: true}
	}
	raw, err := ReadFile(path)
	if err != nil || len(raw) > maxTreeRecord {
		return &previousTree{unreadable: true}
	}
	return &previousTree{raw: raw}
}

// Carried reports whether the package folder at a path of the project was in the
// tree before this command and is the same one: its scripts were reported when
// it was installed, and what they built is still there.
func (r *Run) Carried(at string) bool {
	before := r.facts.carried[at+"/package.json"]
	return before != "" && before == projectlane.FileIdentity(r.Project+"/"+at+"/package.json")
}

// listedScripts is how many packages a line names.
const listedScripts = 25

// sayScripts reports the scripts that did not run. tree reads what was
// published; without it only the lockfile speaks. own asks for the project's
// own scripts too.
func (r *Run) sayScripts(tree bool, previous *previousTree, own bool) {
	r.facts.expected = append(r.facts.expected, "scripts")
	report, err := r.readScripts(tree, previous, own)
	if err == nil {
		r.facts.scripts, _ = json.Marshal(report)
		err = r.printable(report)
	}
	if err != nil {
		r.Say("install scripts did not run (the lane installs with scripts off); the report of which packages have them could not be read: %v", err)
		return
	}
	for _, line := range r.scriptLines(report) {
		r.Say("%s", line)
	}
}

func (r *Run) readScripts(tree bool, previous *previousTree, own bool) (projectlane.ScriptsReport, error) {
	request := projectlane.ScriptsRequest{Members: r.Plan.Members, Limit: 100000}
	if tree && r.Manager.TreeDir() != "" {
		request.TreeRoot = filepath.Join(r.Project, r.Manager.TreeDir())
	}
	if previous != nil {
		request.Previous, request.PreviousUnreadable = previous.raw, previous.unreadable
	}
	if own || len(r.Plan.Members) > 0 {
		request.RootDir = r.Project
	}
	switch {
	case request.PreviousUnreadable:
		r.step("scripts", "--tree", request.TreeRoot, "--previous-unreadable")
	case previous != nil:
		r.step("scripts", "--tree", request.TreeRoot, "--previous")
	default:
		r.step("scripts", "--tree", request.TreeRoot)
	}
	manifest := ""
	if own {
		manifest = r.Plan.Manifest
		request.MemberManifests = slices.Clone(r.Plan.MemberManifests)
	}
	return r.Manager.Scripts(r, manifest, request)
}

// plainPath is a path below the project that a shell takes as one word.
var plainPath = regexp.MustCompile(`\A[A-Za-z0-9~@._+][A-Za-z0-9~@._+-]*(/[A-Za-z0-9~@._+][A-Za-z0-9~@._+-]*)*\z`)

// printable holds every word of the report that becomes part of a command the
// operator may paste into a shell to a plain grammar.
func (r *Run) printable(report projectlane.ScriptsReport) error {
	eco, _ := projectlane.EcosystemOf(r.Manager.Ecosystem())
	bad := errors.New("a token outside its grammar")
	for _, pkg := range slices.Concat(report.Packages, report.Unread) {
		if !eco.ValidName(pkg.Name) || !inside(pkg.Path) || !inside(pkg.RebuildPath) {
			return bad
		}
		if pkg.Host != "" {
			if name, _, _ := cutVersion(pkg.Host); !eco.ValidName(name) {
				return bad
			}
		}
	}
	for _, member := range report.MemberRoots {
		if !projectlane.ValidWorkspaceRel(member.Rel) || !eco.ValidName(member.Name) {
			return bad
		}
	}
	return nil
}

func inside(path string) bool {
	return plainPath.MatchString(path) && !slices.ContainsFunc(strings.Split(path, "/"), func(part string) bool { return part == "." || part == ".." })
}

func cutVersion(spec string) (name, version string, ok bool) {
	at := strings.LastIndexByte(spec, '@')
	if at <= 0 {
		return spec, "", false
	}
	return spec[:at], spec[at+1:], true
}

func (r *Run) scriptLines(report projectlane.ScriptsReport) (lines []string) {
	add := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	tree := report.Source == projectlane.ScriptsSource
	packages, unread := report.Packages[:min(listedScripts, len(report.Packages))], report.Unread[:min(listedScripts, len(report.Unread))]
	more := func(total, listed int) string {
		if total > listed {
			return fmt.Sprintf(", and %d more not listed", total-listed)
		}
		return ""
	}
	var items []string
	for _, pkg := range packages {
		items = append(items, pkg.Name+"@"+pkg.Version+scriptDetail(pkg))
	}
	list := strings.Join(items, ", ") + more(report.Total, len(packages))
	switch {
	case report.Total > 0 && tree:
		add("install scripts did not run (the lane installs with scripts off): %d introduced package(s) have install-time scripts or a binding.gyp on disk: %s", report.Total, list)
	case report.Total > 0:
		against := ""
		if report.Previous == "read" {
			against = " that are new or changed against the installed tree's record"
		}
		add("scripts: no tree was published, so nothing was read from disk; the lockfile declares install scripts for %d package(s)%s: %s", report.Total, against, list)
	}
	if report.UnreadTotal > 0 {
		var names []string
		for _, pkg := range unread {
			names = append(names, pkg.Name+"@"+pkg.Version)
		}
		add("scripts: %d introduced package(s) could not be read, so nothing is said about their scripts and no command is given for them: %s%s", report.UnreadTotal, strings.Join(names, ", "), more(report.UnreadTotal, len(unread)))
	}
	if tree && report.Total > 0 {
		var paths []string
		for _, pkg := range packages {
			paths = append(paths, "./"+pkg.RebuildPath)
		}
		slices.Sort(paths)
		add("scripts: to run them: %s", r.Manager.RunScripts(slices.Compact(paths), report.Total > len(packages)))
	}
	if report.Previous == "unreadable" && report.Total+report.UnreadTotal > 0 {
		add("scripts: the previous tree's record could not be read, so every package of the tree is counted as introduced")
	}
	if report.Root != nil && len(report.Root.Events) > 0 {
		add("this project's own install-time scripts did not run either (%s); to run them: %s", strings.Join(report.Root.Events, ", "), r.Manager.RunOwnScripts("", report.Root.Events))
	}
	for _, member := range report.MemberRoots {
		if len(member.Events) > 0 {
			add("workspace member %s (%s) has install-time scripts that did not run (%s); to run them: %s", member.Rel, member.Name, strings.Join(member.Events, ", "), r.Manager.RunOwnScripts(member.Rel, member.Events))
		}
		if member.Gyp {
			add("workspace member %s (%s) has a binding.gyp file, which the lane did not build", member.Rel, member.Name)
		}
	}
	if report.Root != nil && report.Root.Gyp {
		add("this project has a binding.gyp file, which the lane did not build")
	}
	return lines
}

func scriptDetail(pkg projectlane.ScriptPackage) string {
	var parts []string
	if len(pkg.Events) > 0 {
		parts = append(parts, strings.Join(pkg.Events, ", "))
	}
	if pkg.Gyp {
		parts = append(parts, "binding.gyp")
	}
	if pkg.Host != "" {
		parts = append(parts, "bundled in "+pkg.Host)
	}
	if !pkg.Declared {
		parts = append(parts, "not declared by its lockfile entry")
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, "; ") + ")"
}
