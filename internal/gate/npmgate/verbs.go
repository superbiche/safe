package npmgate

import (
	"context"
	"os"
	"strings"

	"github.com/superbiche/safe/internal/gate"
)

// linked audits what npm link installs: a named package that is not in the
// global space is first installed there from the registry.
func (c *command) linked() int {
	var missing []string
	global, asked := "", false
	for _, word := range c.operands() {
		if c.isDirectory(word) {
			continue
		}
		if !asked {
			global, asked = c.globalModules(), true
		}
		// npm compares the name alone.
		name := word
		if at := strings.LastIndexByte(word, '@'); at > 0 {
			name = word[:at]
		}
		if global != "" && !strings.Contains("/"+name+"/", "/../") {
			if _, err := os.Stat(global + "/" + name + "/package.json"); err == nil {
				continue
			}
		}
		missing = append(missing, gate.NpmSpec(word))
	}
	return c.CheckMany("npm", missing...)
}

// globalModules is the directory npm keeps global packages in for this
// command, "" when it does not say.
func (c *command) globalModules() string {
	npm, refusal := c.FindDelegate("npm")
	if refusal != nil {
		return ""
	}
	words := []string{"root", "--global", "--update-notifier=false"}
	if c.Prefix != "" {
		words = append(words, "--prefix="+c.Prefix)
	}
	if c.Selectors.UserConfig != "" {
		words = append(words, "--userconfig="+c.Selectors.UserConfig)
	}
	if c.Selectors.GlobalConfig != "" {
		words = append(words, "--globalconfig="+c.Selectors.GlobalConfig)
	}
	cmd, finish := c.In("", gate.StepEnv(c.Host.Caller)).DelegateCommand(context.Background(), npm, words...)
	defer finish()
	var out strings.Builder
	cmd.Stdout = &out
	if gate.Bounded(cmd, questionLimit) != 0 {
		return ""
	}
	dir := strings.TrimSpace(out.String())
	if !strings.HasPrefix(dir, "/") || strings.Contains(dir, "\n") {
		return ""
	}
	return dir
}

// auditFix stops npm audit fix, which installs versions of its own choice that
// no audit saw. It passes when it writes the lockfile alone: npm ci then
// installs that lockfile through the gate.
func (c *command) auditFix() int {
	operands := c.operands()
	if len(operands) == 0 || operands[0] != "fix" || c.DryRun || c.PackageLockOnly {
		return 0
	}
	const why = "it installs the versions npm chooses before the gate can judge them"
	const way = "; to allow: run npm audit fix --package-lock-only, then npm ci, which judges what the new lockfile introduces"
	if !c.Host.OperatorTerminal() {
		return c.blocked(why + way)
	}
	c.Host.Printf("safe: npm audit fix installs the versions npm chooses, and nothing audits them. The audited way: npm audit fix --package-lock-only, then npm ci.\n")
	switch c.Ask("safe: run it as typed anyway? [y/N] ") {
	case gate.Yes:
		c.Log("npm", "audit fix", "AUDIT_FIX_CONFIRMED", "")
		return 0
	case gate.Unanswered:
		return c.needsOperator("could not confirm the operator's answer; " + why + way)
	}
	return c.blocked("operator declined; " + why + way)
}

// config stops a session without the operator from changing the settings of
// the operator's npm configuration that the gate relies on: the script policy,
// and where packages come from. The project's own file is a file of the
// project like any other. An editor of the file from another program is
// outside what a gate of npm can see.
func (c *command) config() int {
	operands := c.operands()
	action := "set"
	if Canonical(c.word) == "config" {
		if len(operands) == 0 {
			return c.start()
		}
		action, operands = operands[0], operands[1:]
	}
	var keys []string
	switch action {
	case "set":
		for i := 0; i < len(operands); i++ {
			key, value, attached := strings.Cut(operands[i], "=")
			if !attached && i+1 < len(operands) {
				i++
				value = operands[i]
			}
			key = strings.TrimSpace(key)
			if narrow := narrowing[key]; narrow != "" && strings.TrimSpace(value) == narrow {
				continue
			}
			keys = append(keys, key)
		}
	case "delete", "rm", "del":
		for _, key := range operands {
			keys = append(keys, strings.TrimSpace(key))
		}
	case "edit", "fix":
	default:
		return c.start()
	}
	if c.Usage || c.Host.OperatorTerminal() || c.projectConfig() {
		return c.start()
	}
	what := action + " can change any setting of"
	if action != "edit" && action != "fix" {
		var held []string
		for _, key := range keys {
			if operatorSetting(key) {
				held = append(held, ShowName(key))
			}
		}
		if len(held) == 0 {
			return c.start()
		}
		what = strings.Join(held, ", ") + " belongs to the script policy or the package sources of"
	}
	return c.needsOperator("%s the operator's own npm configuration, which a session without the operator does not change; to allow: run this command in an operator terminal, or set it for this project alone (--location=project)", what)
}

// projectConfig reports whether npm config writes the project's file.
func (c *command) projectConfig() bool {
	if c.Location != "project" || c.Global {
		return false
	}
	for _, name := range c.Host.Caller.Names() {
		if configKey(name) == "global" {
			return false
		}
	}
	return true
}

// operatorSetting reports whether the gate relies on the operator's value of
// an npm setting.
func operatorSetting(key string) bool {
	if _, policy := narrowing[key]; policy {
		return true
	}
	switch key {
	case "registry", "userconfig", "globalconfig", "":
		return true
	}
	return strings.HasPrefix(key, "//") || strings.HasPrefix(key, "_") || strings.HasSuffix(key, ":registry")
}
