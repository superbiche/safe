package npmgate

import "strings"

// Commands and Aliases are npm's lib/utils/cmd-list.js. The aliases are a
// dispatch surface: npm's abbreviation table includes their keys, then
// dereferences the winning alias, so an exact alias that is not gated (`c`,
// config) wins over a gated prefix (`ci`). The live oracle
// (tests/live/npm_abbrev_oracle.sh) compares both with the npm the gate
// delegates to.
var Commands = []string{
	"access", "approve-scripts", "audit", "bugs", "cache", "ci", "completion", "config", "dedupe",
	"deny-scripts", "deprecate", "diff", "dist-tag", "docs", "doctor", "edit", "exec", "explain", "explore",
	"find-dupes", "fund", "get", "help", "help-search", "init", "install", "install-ci-test",
	"install-scripts", "install-test", "link", "ll", "login", "logout", "ls", "org", "outdated", "owner",
	"pack", "patch", "ping", "pkg", "prefix", "profile", "prune", "publish", "query", "rebuild", "repo", "restart",
	"root", "run", "sbom", "search", "set", "stage", "start", "stop", "team", "test", "token", "trust", "undeprecate",
	"uninstall", "unpublish", "update", "version", "view", "whoami",
}

// Aliases maps each alias of cmd-list.js to its command.
var Aliases = [][2]string{
	{"author", "owner"}, {"home", "docs"}, {"issues", "bugs"}, {"info", "view"}, {"show", "view"}, {"find", "search"},
	{"add", "install"}, {"unlink", "uninstall"}, {"remove", "uninstall"}, {"rm", "uninstall"}, {"r", "uninstall"},
	{"un", "uninstall"}, {"rb", "rebuild"}, {"list", "ls"}, {"ln", "link"}, {"create", "init"}, {"i", "install"},
	{"it", "install-test"}, {"cit", "install-ci-test"}, {"u", "update"}, {"up", "update"}, {"c", "config"}, {"s", "search"},
	{"se", "search"}, {"tst", "test"}, {"t", "test"}, {"ddp", "dedupe"}, {"v", "view"}, {"run-script", "run"},
	{"clean-install", "ci"}, {"clean-install-test", "install-ci-test"}, {"x", "exec"}, {"why", "explain"},
	{"la", "ll"}, {"verison", "version"}, {"ic", "ci"}, {"innit", "init"}, {"in", "install"}, {"ins", "install"}, {"inst", "install"},
	{"insta", "install"}, {"instal", "install"}, {"isnt", "install"}, {"isnta", "install"}, {"isntal", "install"},
	{"isntall", "install"}, {"install-clean", "ci"}, {"isntall-clean", "ci"}, {"hlep", "help"},
	{"dist-tags", "dist-tag"}, {"upgrade", "update"}, {"udpate", "update"}, {"rum", "run"}, {"sit", "install-ci-test"},
	{"urn", "run"}, {"ogr", "org"},
}

// A Class is what the gate does with an npm command.
type Class string

const (
	// ClassNone: the gate does not gate the command; it goes to npm.
	ClassNone Class = ""
	// ClassInstall, ClassCI, ClassUpdate and ClassDedupe (dedupe and prune)
	// are the project lane's, or the ordinary gate's with the lane off.
	ClassInstall Class = "install"
	ClassCI      Class = "ci"
	ClassUpdate  Class = "update"
	ClassDedupe  Class = "dedupe"
	// ClassInstallTest and ClassInstallCITest run the project's tests after
	// the install: the ordinary gate, as install and ci.
	ClassInstallTest   Class = "install-test"
	ClassInstallCITest Class = "install-ci-test"
	// ClassExec fetches and runs a package.
	ClassExec Class = "exec"
	// ClassScriptHold can rebuild or reinstall a dependency without being an
	// install: the script policy is enforced, nothing is audited.
	ClassScriptHold Class = "script-hold"
	// ClassScriptsPolicy changes which scripts npm approves.
	ClassScriptsPolicy Class = "scripts-policy"
	// ClassInit fetches and runs an initializer when it names one.
	ClassInit Class = "init"
	// ClassConfig can rewrite the operator's npm configuration.
	ClassConfig Class = "config"
)

// TargetClass is the class of a canonical npm command.
func TargetClass(command string) Class {
	switch command {
	case "install":
		return ClassInstall
	case "ci":
		return ClassCI
	case "install-test":
		return ClassInstallTest
	case "install-ci-test":
		return ClassInstallCITest
	case "update":
		return ClassUpdate
	case "exec":
		return ClassExec
	case "dedupe", "prune":
		return ClassDedupe
	case "rebuild", "edit", "link", "patch", "uninstall", "audit":
		return ClassScriptHold
	case "install-scripts", "approve-scripts", "deny-scripts":
		return ClassScriptsPolicy
	case "init":
		return ClassInit
	case "config", "set":
		return ClassConfig
	}
	return ClassNone
}

// Normalize is npm's first step on the command word: every uppercase letter
// becomes `-` and its lowercase form. The gate classifies the normalized word
// and hands npm the word as it was written.
func Normalize(token string) string {
	var b strings.Builder
	for i := 0; i < len(token); i++ {
		c := token[i]
		if c >= 'A' && c <= 'Z' {
			b.WriteByte('-')
			b.WriteByte(c + 'a' - 'A')
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func aliasTarget(token string) (string, bool) {
	for _, a := range Aliases {
		if a[0] == token {
			return a[1], true
		}
	}
	return "", false
}

// deref follows aliases to a command, in as many steps as there are
// aliases: a cycle is a broken snapshot, not a way past the gate.
func deref(target string) (string, bool) {
	for range Aliases {
		next, ok := aliasTarget(target)
		if !ok {
			return target, true
		}
		target = next
	}
	return "", false
}

// classOrder decides between several gated commands a prefix could name:
// a new collision never becomes a way past the gate.
var classOrder = []Class{
	ClassCI, ClassDedupe, ClassInstall, ClassUpdate, ClassInstallTest, ClassInstallCITest,
	ClassExec, ClassScriptHold, ClassScriptsPolicy, ClassInit, ClassConfig,
}

// SubcommandClass classifies the command word as npm dispatches it: an exact
// alias first, over the whole alias map; then an exact command; then any
// unique prefix of two characters or more of a command or an alias key. A
// prefix that could name a gated command is gated, even where npm would
// report it ambiguous.
func SubcommandClass(word string) Class {
	token := Normalize(word)
	if target, ok := aliasTarget(token); ok {
		command, ok := deref(target)
		if !ok {
			return ClassNone
		}
		return TargetClass(command)
	}
	if c := TargetClass(token); c != ClassNone {
		return c
	}
	if len(token) < 2 {
		return ClassNone
	}
	for _, class := range classOrder {
		for _, candidate := range Commands {
			if strings.HasPrefix(candidate, token) && TargetClass(candidate) == class {
				return class
			}
		}
		for _, a := range Aliases {
			if !strings.HasPrefix(a[0], token) {
				continue
			}
			if command, ok := deref(a[0]); ok && TargetClass(command) == class {
				return class
			}
		}
	}
	return ClassNone
}

// Canonical is the gated command npm dispatches the word to, by the rules of
// SubcommandClass; an exact alias gives its command, gated or not. It is ""
// when the word names no gated command.
func Canonical(word string) string {
	token := Normalize(word)
	if target, ok := aliasTarget(token); ok {
		command, _ := deref(target)
		return command
	}
	if TargetClass(token) != ClassNone {
		return token
	}
	if len(token) < 2 {
		return ""
	}
	for _, class := range classOrder {
		for _, candidate := range Commands {
			if strings.HasPrefix(candidate, token) && TargetClass(candidate) == class {
				return candidate
			}
		}
		for _, a := range Aliases {
			if !strings.HasPrefix(a[0], token) {
				continue
			}
			if command, ok := deref(a[0]); ok && TargetClass(command) == class {
				return command
			}
		}
	}
	return ""
}
