package npmgate

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/laneredact"
)

// configKey is the npm setting an environment variable names, "" for another
// variable. npm reads the names in any case, with "-" or "_".
func configKey(name string) string {
	key, ok := strings.CutPrefix(strings.ReplaceAll(strings.ToLower(name), "-", "_"), "npm_config_")
	if !ok {
		return ""
	}
	return strings.ReplaceAll(key, "_", "-")
}

// The value that narrows each boolean of the script policy. allow-scripts is a
// list: any value of it widens.
var narrowing = map[string]string{"ignore-scripts": "true", "strict-allow-scripts": "true", "dangerously-allow-all-scripts": "false", "allow-scripts": ""}

// dropWideningEnv takes the script policy out of the caller's environment,
// which npm reads above every configuration file. What narrows the policy
// stays, under one spelling, and wins over another spelling that widens it. It
// returns the names whose value widened the policy.
func (c *command) dropWideningEnv() (widened []string) { return DropWideningEnv(c.Host.Caller) }

// DropWideningEnv is dropWideningEnv for a tool that starts npm itself.
func DropWideningEnv(env *callerenv.Env) (widened []string) {
	keep := map[string]bool{}
	for _, name := range env.Names() {
		key := configKey(name)
		narrow, policy := narrowing[key]
		if !policy {
			continue
		}
		switch value := strings.TrimSpace(env.Get(name)); {
		case value == "": // npm ignores it
		case narrow != "" && strings.EqualFold(value, narrow):
			keep[key] = true
		default:
			widened = append(widened, name)
		}
		env.Unset(name)
	}
	for key := range keep {
		env.Set("npm_config_"+strings.ReplaceAll(key, "-", "_"), narrowing[key])
	}
	return widened
}

const ignoreScripts = "npm_config_ignore_scripts"

// policyCanChange reports whether something npm reads for this command could
// stand above the operator's own npm configuration, or replace it: a project
// .npmrc, or another choice of the files npm reads. A project file counts
// wherever npm could look for one.
func (c *command) policyCanChange() bool {
	env := c.Host.Caller
	if c.Seen["userconfig"] || c.Seen["globalconfig"] || env.Get("HOME") != c.Host.Roots.Home || env.Get("PREFIX") != "" || env.Get("DESTDIR") != "" {
		return true
	}
	for _, name := range env.Names() {
		if key := configKey(name); key == "userconfig" || key == "globalconfig" || key == "prefix" {
			return true
		}
	}
	dirs := []string{c.Path(".")}
	if c.Prefix != "" {
		dirs = append(dirs, c.Path(c.Prefix))
	}
	for _, dir := range dirs {
		dir, err := filepath.Abs(dir)
		if err != nil {
			return true
		}
		for {
			file := filepath.Join(dir, ".npmrc")
			if file != filepath.Join(c.Host.Roots.Home, ".npmrc") {
				if _, err := os.Lstat(file); err == nil {
					return true
				}
			}
			if dir == "/" {
				break
			}
			dir = filepath.Dir(dir)
		}
	}
	return false
}

// holdScripts puts the operator's own ignore-scripts in the environment of the
// command, where it stands above the project's .npmrc, above another user
// file and above --prefix. An answer that cannot be had holds the scripts. An
// audit of a command that another tool starts sets it too: that tool hands it
// over.
func (c *command) holdScripts() {
	if c.IgnoreScripts == "1" || c.Host.Caller.Get(ignoreScripts) == "true" {
		return
	}
	answer := c.operatorIgnoresScripts()
	if answer.known && !answer.ignore {
		return
	}
	c.Host.Caller.Set(ignoreScripts, "true")
	const allow = "holding ignore-scripts=true for this command; to allow scripts, pass a script-policy option on the command line at an operator terminal or "
	verb := Canonical(c.word)
	switch {
	case answer.known:
	case answer.escape:
		c.Host.Errorf("safe: npm %s: operator npm configuration (%s) holds a backslash escape safe does not read, which can hide a value taken from the environment — "+allow+"write that file without the escape", verb, Clean(answer.file))
	case answer.file != "":
		c.Host.Errorf("safe: npm %s: operator npm configuration (%s) takes a setting that decides the script policy from the environment — "+allow+"write its value in that file", verb, Clean(answer.file))
	default:
		c.Host.Errorf("safe: npm %s: could not read the operator's npm ignore-scripts setting (config query failed, not a package finding) — holding ignore-scripts=true for this command", verb)
	}
}

// targets are the operands of a command for a question. none words an empty
// list.
func targets(words []string, none string) string {
	if len(words) == 0 {
		return "targets: " + none
	}
	shown := make([]string, len(words))
	for i, word := range words {
		shown[i] = Clean(word)
	}
	return "targets: " + strings.Join(shown, " ")
}

// held gates a command that can rebuild or reinstall a dependency without
// being an install: audit, edit, link, patch, rebuild, uninstall. Nothing of
// it runs a script against the operator's own policy.
func (c *command) held() int {
	if c.Usage {
		return c.start()
	}
	verb := Canonical(c.word)
	switch verb {
	case "link":
		if code := c.linked(); code != 0 {
			return code
		}
	case "audit":
		if code := c.auditFix(); code != 0 {
			return code
		}
	}
	if len(c.ScriptWiden) > 0 {
		return c.widened()
	}
	if names := c.dropWideningEnv(); len(names) > 0 {
		c.Host.Errorf("safe: npm %s: ignored widening script-policy environment (%s); to run install scripts, pass a script-policy option on the command line at an operator terminal", c.word, strings.Join(names, ", "))
	}
	c.holdScripts()
	return c.start()
}

// widened asks the operator about a command that lets install scripts run.
func (c *command) widened() int {
	options := slices.Compact(slices.Sorted(slices.Values(c.ScriptWiden)))
	cause := strings.Join(options, ", ")
	if !c.Host.OperatorTerminal() {
		return c.needsOperator("%s is a script-policy option that requires confirmation; to allow: run this command in an operator terminal to confirm", cause)
	}
	c.Host.Printf("safe: npm %s passes a script-policy option (%s) — dependency install scripts may run (%s).\n", c.word, cause, targets(c.operands(), "every package of the tree (no target named)"))
	if approved := c.approvedScripts(); approved != "" {
		c.Host.Printf("safe: package.json allowScripts: %s.\n", approved)
	}
	switch c.Ask("safe: run this command as typed and allow install scripts, this once? [y/N] ") {
	case gate.Yes:
		c.Log("npm", c.word, "SCRIPT_HOLD_CONFIRMED", "")
		return c.start()
	case gate.Unanswered:
		return c.needsOperator("%s is a script-policy option that requires confirmation (could not read operator terminal); to allow: run this command in an operator terminal to confirm", cause)
	}
	return c.blocked("operator declined script-policy option (%s)", cause)
}

// approvedScripts are the install scripts the project's package.json already
// approves.
func (c *command) approvedScripts() string {
	dir := c.Path(".")
	if c.Prefix != "" {
		dir = c.Path(c.Prefix)
	}
	dir, err := filepath.Abs(dir)
	if err == nil {
		dir, err = filepath.EvalSymlinks(dir)
	}
	for ; err == nil; dir = filepath.Dir(dir) {
		raw, readErr := os.ReadFile(filepath.Join(dir, "package.json"))
		if readErr == nil {
			var manifest struct{ AllowScripts map[string]any }
			if json.Unmarshal(raw, &manifest) != nil {
				return ""
			}
			var list []string
			for name, value := range manifest.AllowScripts {
				text, _ := json.Marshal(value)
				list = append(list, name+"="+strings.Trim(string(text), `"`))
			}
			slices.Sort(list)
			return Clean(strings.Join(list, ", "))
		}
		if dir == "/" {
			break
		}
	}
	return ""
}

// approvals gates the commands that write npm's script approvals into the
// project. The listings pass.
func (c *command) approvals() int {
	if c.Usage {
		return c.start()
	}
	operands, action := c.operands(), ""
	switch Canonical(c.word) {
	case "install-scripts":
		if len(operands) > 0 {
			action, operands = operands[0], operands[1:]
		}
		if action == "" || action == "ls" || action == "list" || action == "prune" && c.DryRun {
			return c.start()
		}
	case "approve-scripts":
		if c.AllowScriptsPending && !c.All && len(operands) == 0 {
			return c.start()
		}
	}
	const writes = "writes package.json#allowScripts against the operator's script policy"
	const allow = "; to allow: run this command in an operator terminal to confirm"
	if !c.Host.OperatorTerminal() {
		return c.needsOperator(writes + allow)
	}
	what := targets(operands, "none named")
	if c.All {
		what = "targets: --all (every package with unreviewed install scripts)"
	}
	shown, logged := c.word, c.word
	if action != "" {
		shown, logged = shown+" "+Clean(action), logged+":"+Clean(action)
	}
	c.Host.Printf("safe: npm %s writes package.json#allowScripts (install-script approval policy; %s).\n", shown, what)
	switch c.Ask("safe: allow this script-approval change at your terminal? [y/N] ") {
	case gate.Yes:
		c.Log("npm", logged, "SCRIPTS_POLICY_CONFIRMED", "")
		return c.start()
	case gate.Unanswered:
		return c.needsOperator(writes + " (could not read operator terminal)" + allow)
	}
	return c.blocked("operator declined script-approval change")
}

// allowGrantedScripts lets a global install run the install scripts the
// operator reviewed: npm 12 takes the list of allowed packages for one
// command, and fails on a script outside it.
//
// The scripts were reviewed as the default registry serves them, and npm's
// list holds no registry. So every package of the list must come from there,
// and one that was asked for and does not leaves all scripts skipped.
func (c *command) allowGrantedScripts(specs []string) {
	var matched []string
	for _, spec := range specs {
		name, version := gate.SplitSpec(spec)
		granted := c.ScriptGrant(name)
		switch {
		case granted == "":
		case granted == version:
			matched = append(matched, name+"@"+version)
		default:
			c.Host.Errorf("safe: scripts grant for %s is pinned to %s@%s — run npm i -g %s@%s to execute its reviewed install scripts", name, name, granted, name, granted)
		}
	}
	if len(matched) == 0 {
		return
	}
	asked := strings.Join(matched, ",")
	if !host.Executable(c.Host.Dir + "/safe-audit") {
		c.Host.Errorf("safe: scripts grant matched (%s) but the effective install source cannot be verified (safe audit unavailable) — install scripts stay skipped", asked)
		return
	}
	var verified []string
	for _, spec := range c.ScriptGrants() {
		name, _ := gate.SplitSpec(spec)
		source := c.EffectiveSource(name, "npm")
		if source == "implicit-default" {
			verified = append(verified, spec)
			continue
		}
		if source == "" {
			source = "unverifiable"
		}
		c.Host.Errorf("safe: scripts grant %s is not bound to the default registry here (source '%s') — excluded from script authorization", spec, laneredact.Text(source))
	}
	for _, spec := range matched {
		if !slices.Contains(verified, spec) {
			c.Host.Errorf("safe: scripts grant for %s was reviewed against the default registry; the effective source here differs — install scripts stay skipped", spec)
			return
		}
	}
	version := c.npmVersion()
	major, _, _ := strings.Cut(version, ".")
	if n, err := strconv.Atoi(major); err != nil || n < 12 {
		if version == "" {
			version = "unknown"
		}
		c.Host.Errorf("safe: scripts grant matched (%s) but npm %s has no per-command allow-scripts (needs >= 12) — scripts stay skipped; fallback: after the install, run only the audited script from the package directory", asked, Clean(version))
		return
	}
	env := c.Host.Caller
	env.Set(ignoreScripts, "false")
	env.Set("npm_config_allow_scripts", strings.Join(verified, ","))
	env.Set("npm_config_strict_allow_scripts", "true")
	c.Log("npm", asked, "SCRIPTS_ALLOW_INJECTED", "")
}

// npmVersion is the version of the npm the command will run, "" when it does
// not say.
func (c *command) npmVersion() string {
	delegate, refusal := c.FindDelegate("npm")
	if refusal != nil {
		return ""
	}
	cmd, finish := c.In("", gate.StepEnv(c.Host.Caller)).DelegateCommand(context.Background(), delegate, "--version")
	defer finish()
	out, _ := cmd.Output()
	return strings.TrimSpace(string(out))
}
