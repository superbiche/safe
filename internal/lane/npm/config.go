//go:build linux

package npm

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// npmFloor is the first npm with every option below, and wanted are the
// options the lane relies on. An npm that ignores one of them would fetch a
// git source or a version inside the cooldown without a word.
const npmFloor = "11.12.1"

var wanted = []string{"allow-git", "git", "replace-registry-host", "cache", "logs-dir", "logs-max", "heading", "color",
	"loglevel", "min-release-age", "min-release-age-exclude", "workspaces"}

// errAsk: the selected npm's modules gave no usable answer.
var errAsk = errors.New("the selected npm could not be asked")

var semanticVersion = regexp.MustCompile(`\A[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]*)?\z`)

// capability reads what this npm defines, from its own definitions and never
// from its version alone.
func (rt *runtime) capability() error {
	var answer struct {
		Version string   `json:"version"`
		AtFloor *bool    `json:"atFloor"`
		Missing []string `json:"missing"`
		Defined []string `json:"defined"`
	}
	question := map[string]any{"floor": npmFloor, "options": wanted, "optional": []string{"allow-remote"}}
	if rt.probe(rt.scratch+"/neutral", "capability", question, &answer) != 0 || !semanticVersion.MatchString(answer.Version) || answer.AtFloor == nil || answer.Missing == nil ||
		slices.ContainsFunc(answer.Missing, func(option string) bool { return !slices.Contains(wanted, option) }) {
		return errAsk
	}
	rt.version = answer.Version
	rt.allowRemote = slices.Contains(answer.Defined, "allow-remote")
	if !*answer.AtFloor || len(answer.Missing) > 0 {
		return unfit{"an npm (" + answer.Version + ") that is older than " + npmFloor + " or does not define " + strings.Join(answer.Missing, ", ") + " — it cannot be shown to keep git sources out"}
	}
	return nil
}

// deref is the command npm itself takes a word for, empty for none.
func (rt *runtime) deref(word string) (string, error) {
	var answer struct {
		Command json.RawMessage `json:"command"`
	}
	if rt.probe(rt.scratch+"/neutral", "deref", map[string]string{"token": word}, &answer) != 0 || answer.Command == nil {
		return "", errAsk
	}
	command := ""
	if json.Unmarshal(answer.Command, &command) != nil {
		return "", errAsk
	}
	return command, nil
}

// agreement has npm's own parser read what admission took for a registry
// request.
func (rt *runtime) agreement(checked []projectlane.Checked) error {
	var answer struct {
		Disagreements []projectlane.Checked `json:"disagreements"`
	}
	if rt.probe(rt.scratch+"/neutral", "agreement", map[string]any{"checked": checked}, &answer) != 0 || answer.Disagreements == nil {
		return errAsk
	}
	if len(answer.Disagreements) > 0 {
		first := answer.Disagreements[0]
		return unfit{first.Kind + " " + first.Name + " " + first.Spec + ", which npm's own parser does not read as a registry request"}
	}
	return nil
}

// selected is what npm would install here: the platform and the omissions.
func (rt *runtime) selected(platform json.RawMessage) (projectlane.Selection, error) {
	var answer struct {
		OS   string   `json:"os"`
		CPU  string   `json:"cpu"`
		Libc *string  `json:"libc"`
		Omit []string `json:"omit"`
	}
	if rt.probe(rt.scratch+"/neutral", "selection", map[string]any{"config": platform}, &answer) != 0 ||
		answer.OS == "" || answer.CPU == "" || answer.Omit == nil || answer.Libc != nil && *answer.Libc == "" {
		return projectlane.Selection{}, errAsk
	}
	selection := projectlane.Selection{Omit: answer.Omit, OS: answer.OS, CPU: answer.CPU}
	if answer.Libc != nil {
		selection.Libc = *answer.Libc
	}
	// No platform has a NUL in its name, and a report could not show it.
	if strings.ContainsRune(selection.OS+selection.CPU+selection.Libc, 0) || selection.Validate() != nil {
		return projectlane.Selection{}, errAsk
	}
	return selection, nil
}

// --- the command lines ---------------------------------------------------------

// lines makes npm's command lines. Every one names npm's cache and logs, keeps
// git and foreign registry hosts out and sets the release-age filter, so that
// no configuration decides any of it.
type lines struct {
	cache, logs string
	days        int
	excludes    []string
	// alone keeps npm out of the directories above the project.
	alone    bool
	lockOnly bool
	// projected are the words of the command for the projection, its verb
	// first. carried are those the frozen install gets as well.
	projected, carried []string
	// shown go to the frozen install alone, which prints for the caller.
	shown []string
	// allowRemote: see tarballs.
	allowRemote bool
}

func (l lines) places() []string {
	flags := []string{"--cache=" + l.cache, "--logs-dir=" + l.logs, "--logs-max=0", "--replace-registry-host=never", noUpdateCheck,
		"--min-release-age=" + strconv.Itoa(l.days)}
	for _, name := range l.excludes {
		flags = append(flags, "--min-release-age-exclude="+name)
	}
	if len(l.excludes) == 0 {
		// The empty list takes the place of any other one.
		flags = append(flags, "--min-release-age-exclude=")
	}
	return flags
}

func (l lines) common() []string {
	return append([]string{"--ignore-scripts", "--no-audit", "--no-fund", "--git=" + noGit, "--allow-git=none"}, l.places()...)
}

func (l lines) pin() []string {
	if l.alone {
		return []string{"--no-workspaces"}
	}
	return nil
}

// readable makes npm's error lines the same on every machine.
var readable = []string{"--heading=npm", "--no-color", "--loglevel=error"}

// tarballs opens the archives of a registry to an npm that has a gate for
// them. Outside its install path npm fetches a registry archive by its bare
// location, which npm 12 takes for a remote source and refuses. The projection
// does it for a package with bundled dependencies, and `npm pack` always. The
// frozen install does not, and gets no such word.
func (l lines) tarballs() []string {
	if l.allowRemote {
		return []string{"--allow-remote=all"}
	}
	return nil
}

func (l lines) projection() []string {
	return slices.Concat([]string{"--package-lock-only"}, l.common(), readable, l.pin(), l.projected, l.tarballs())
}

func (l lines) install() []string {
	return slices.Concat([]string{"ci"}, l.common(), l.pin(), l.carried, l.shown)
}

// check is npm's own frozen check: the install without the installation.
func (l lines) check() []string {
	return slices.Concat([]string{"ci", "--dry-run"}, l.common(), readable, l.pin(), l.carried)
}

// archive downloads one package. The project's own workspaces are nothing to
// it, so every project gets the pin.
func (l lines) archive(spec, dir string) []string {
	return slices.Concat([]string{"pack", spec, "--ignore-scripts"}, l.places(),
		[]string{"--no-workspaces", "--pack-destination=" + dir, "--dry-run=false", "--min-release-age=0"}, l.tarballs())
}

// --- the configuration in effect -------------------------------------------------

// finding is a setting the lane cannot follow, by name and never by value.
type finding struct {
	Cause    string `json:"cause"`
	Key      string `json:"key"`
	Variable string `json:"variable"`
	Layer    string `json:"layer"`
}

// reading is what npm loads for the command.
type reading struct {
	finding
	Registries json.RawMessage `json:"registries"`
	Platform   json.RawMessage `json:"platform"`
	// InURL: a registry's own URL carries credentials.
	InURL bool `json:"credentialsInURL"`
	// LegacyPeers is npm's legacy-peer-deps.
	LegacyPeers bool `json:"legacyPeers"`
}

var variableName = regexp.MustCompile(`\A[A-Za-z_][A-Za-z0-9_]*\z`)

// settings has npm's own loader read the configuration for both command lines,
// in all three copies of the project, and hold them to each other. found is a
// setting the lane cannot follow. The probe keeps the files' identities next to
// its question: the frozen install compares them again in the staging directory.
func (rt *runtime) settings(l lines) (answer reading, found *finding, err error) {
	snapshot := rt.scratch + "/snapshot"
	var first struct {
		finding
		Names []string `json:"names"`
	}
	if rt.probe(snapshot, "config-discover", map[string]any{"argv": l.projection()}, &first) != 0 || first.Cause == "" && first.Names == nil {
		return answer, nil, errNames
	}
	if first.Cause != "" {
		return answer, &first.finding, nil
	}
	for _, name := range first.Names {
		if variableName.MatchString(name) {
			rt.carry(name)
		}
	}
	question := map[string]any{
		"snap": snapshot, "proj": rt.scratch + "/projection", "frozen": rt.scratch + "/frozen",
		"git": noGit, "audit": rt.scratch + "/" + configOut, "cache": l.cache, "logs": l.logs, "names": first.Names, "never": neverKeys,
		"cooldownDays": l.days, "cooldownExcludes": append([]string{}, l.excludes...), "pinNoWorkspaces": l.alone, "lockOnly": l.lockOnly,
		"projectionArgv": l.projection(), "frozenArgv": l.install(),
	}
	raw, marshalled := json.Marshal(question)
	if marshalled != nil || lane.WriteFile(rt.scratch+"/"+configIn, raw) != nil {
		return answer, nil, errEffective
	}
	said, code := rt.ask(rt.scratch+"/neutral", "config-audit", question)
	if code != 0 || json.Unmarshal(said, &answer) != nil || lane.WriteFile(rt.scratch+"/"+configOut, said) != nil {
		return answer, nil, errEffective
	}
	if answer.Cause != "" {
		return answer, &answer.finding, nil
	}
	if _, err := projectlane.ReadRegistriesConfig(answer.Registries); err != nil || !strings.HasPrefix(string(answer.Platform), "{") {
		return answer, nil, errEffective
	}
	return answer, nil, nil
}

var (
	errNames     = errors.New("npm's configuration references cannot be read")
	errEffective = errors.New("npm's effective configuration cannot be read")
)

// text words a finding, for the lane and for safe doctor alike. confirmable:
// the setting only keeps the lane from judging, so the operator can take the
// other route. known is false for a cause this program has no words for.
func (f finding) text() (detail string, confirmable, known bool) {
	expands := "npm setting " + f.Key + " in the " + f.Layer + " configuration expands ${" + f.Variable + "}, which the lane cannot carry"
	switch f.Cause {
	case "startup":
		return "the npm start-up setting " + f.Key + " in the " + f.Layer + " configuration", false, true
	case "control_variable":
		return expands + " (use another variable name)", false, true
	case "alternate_config", "untrusted_expansion":
		return expands, false, true
	case "setting_expansion":
		return "npm setting " + f.Key + " expands ${" + f.Variable + "}, which can only be carried to credential and transport settings", true, true
	case "relative_tls_file":
		return "npm setting " + f.Key + " in the " + f.Layer + " configuration uses a relative path", true, true
	case "parity":
		return "npm configuration depends on PWD (" + f.Key + ")", true, true
	case "projection_parity":
		return "npm configuration differs between the snapshot and the projection (" + f.Key + ")", true, true
	case "frozen_parity":
		return "npm configuration the frozen installation reads differently from the projection (" + f.Key + ")", true, true
	case "setting":
		switch f.Key {
		case "global":
			return "global mode set by configuration (use the plain form -g or --global on the command line)", true, true
		case "workspace", "workspaces", "include-workspace-root":
			return "a workspace selection set by configuration (" + f.Key + ")", true, true
		case "before":
			return "a before date set by configuration", true, true
		}
		return "the npm setting (" + f.Key + ")", true, true
	case "invariant", "changed_config":
		if f.leaves() {
			return "npm did not honour --no-workspaces in its effective configuration, so the lane cannot guarantee npm will stay inside this project", false, true
		}
		return "the npm setting (" + f.Key + ") cannot be held across the lane's runs", false, true
	}
	return "npm's configuration probe returned an unknown result", false, false
}

// leaves: npm would look at the directories above the project after all.
func (f finding) leaves() bool {
	return (f.Cause == "invariant" || f.Cause == "changed_config") && f.Key == "workspaces"
}

// refuse stops the command on a setting.
func (c *command) refuse(r *lane.Run, f finding) *lane.Stop {
	detail, confirmable, known := f.text()
	switch {
	case !known:
		return lane.Broken(detail, "rerun install.sh and retry")
	case f.leaves():
		return lane.Refuse(host.Policy, detail, "run safe doctor or update npm, then retry")
	}
	c.startup = c.startup || f.Cause == "startup"
	stop := r.Unsupported(detail)
	if confirmable {
		stop.As(lane.ManagerSetting)
		switch f.Layer {
		case "project":
			return r.Standing(stop, []string{".npmrc"})
		case "user", "global", "builtin":
			// The operator's own files, never the command's.
			return r.Standing(stop, nil)
		}
	}
	return stop
}

// lines are the command lines of this command.
func (c *command) lines(r *lane.Run) lines {
	l := lines{cache: r.Storage.Dir("npm-cache"), logs: r.Storage.Dir("npm-logs"), days: r.Policy.CooldownDays, excludes: c.excludes,
		alone: c.alone, lockOnly: r.Plan.LockOnly, projected: c.projected, carried: c.carried, shown: c.shown, allowRemote: c.rt.allowRemote}
	if c.ownCache {
		l.cache = r.Scratch + "/npm-cache"
	}
	if r.Verb == "ci" {
		l.carried = append(slices.Clone(c.carried), c.choice.args...)
	}
	return l
}

// configure reads the configuration in effect for the command's lines, and
// what it says of the platform and of the registries.
func (c *command) configure(r *lane.Run) *lane.Stop {
	answer, found, err := c.rt.settings(c.lines(r))
	if err == nil && found == nil && answer.InURL {
		// npm names each entry of its cache by the URL it asked, credentials
		// included. Such a command gets a cache that ends with it.
		c.ownCache = true
		answer, found, err = c.rt.settings(c.lines(r))
	}
	if err != nil {
		return lane.Broken(err.Error(), "fix npm configuration or rerun install.sh, then retry")
	}
	if found != nil {
		return c.refuse(r, *found)
	}
	if c.selection, err = c.rt.selected(answer.Platform); err != nil {
		return r.Unsupported("an npm whose platform selection cannot be read from its Node runtime")
	}
	c.selection.LegacyPeers = answer.LegacyPeers
	if lane.WriteFile(c.registries(r), answer.Registries) != nil {
		return lane.Broken("npm's registry mapping cannot be prepared", "fix temporary storage and retry")
	}
	return nil
}

func (c *command) registries(r *lane.Run) string { return r.Scratch + "/registries.json" }

// shown is a list of findings as one parenthesis holds it.
func shown(findings []projectlane.AdmitFinding) string {
	var texts []string
	for _, f := range findings {
		texts = append(texts, f.Reason+": "+f.Detail)
	}
	return laneredact.Text(strings.Join(texts, ";"))
}
