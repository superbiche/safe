package npmgate

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/gate"
)

// scriptAnswer is the operator's own ignore-scripts. When it is not known,
// file is the configuration file that made it so, if one did, and escape says
// that a backslash of it did.
type scriptAnswer struct {
	known, ignore bool
	file          string
	escape        bool
}

const questionLimit = 10 * time.Second

// operatorIgnoresScripts asks npm for the operator's own ignore-scripts: the
// user and global files and npm's default, without the command line, the
// project or the caller's environment.
//
// The npm that runs the command answers, since each installation has a global
// file of its own. It is asked from an empty private directory whose
// package.json ends npm's walk to a project.
//
// true is taken as it is. false would let scripts run, so it must be shown
// that npm read every file there is and that no variable of the caller decided
// it: the plain listing must be the one of this very call (it shows the random
// cache directory given on the command line), name no layer but the operator's,
// and each file must be readable and pass decidedByEnv.
func (c *command) operatorIgnoresScripts() scriptAnswer {
	var unknown scriptAnswer
	npm, ok := c.projectNpm()
	if !ok || c.Host.Roots.Home == "" {
		return unknown
	}
	scratch, err := c.Host.MkdirTemp("npm-policy-")
	if err != nil {
		return unknown
	}
	defer os.RemoveAll(scratch)
	cache, err := os.MkdirTemp(scratch, "cache-")
	if err != nil || os.WriteFile(filepath.Join(scratch, "package.json"), []byte("{}\n"), 0o600) != nil {
		return unknown
	}

	env := c.Host.Caller.Clone()
	for _, name := range env.Names() {
		if configKey(name) != "" {
			env.Unset(name)
		}
	}
	env.Unset("PREFIX", "DESTDIR", "NODE_OPTIONS")
	env.Set("HOME", c.Host.Roots.Home)
	if npm.Argv0 == "" {
		// The launcher finds its Node on PATH: the one beside it.
		env.Set("PATH", filepath.Dir(npm.Path)+":"+env.Get("PATH"))
	}
	asker := c.In(scratch, env)
	ask := func(json ...string) (string, bool) {
		words := append([]string{"config", "list"}, json...)
		words = append(words, "--cache="+cache, "--logs-dir="+scratch+"/logs", "--logs-max=0", "--update-notifier=false")
		cmd, finish := asker.DelegateCommand(context.Background(), npm, words...)
		defer finish()
		var out bytes.Buffer
		cmd.Stdout = &out
		code := gate.Bounded(cmd, questionLimit)
		return out.String(), code == 0
	}
	return c.readPolicy(ask, cache)
}

// readPolicy reads npm's two answers.
func (c *command) readPolicy(ask func(json ...string) (string, bool), cache string) scriptAnswer {
	var unknown scriptAnswer
	text, ok := ask("--json")
	if !ok {
		return unknown
	}
	var settings map[string]any
	if json.Unmarshal([]byte(text), &settings) != nil {
		return unknown
	}
	ignore, ok := settings["ignore-scripts"].(bool)
	if !ok || ignore {
		return scriptAnswer{known: ok, ignore: ignore}
	}
	user, _ := settings["userconfig"].(string)
	global, _ := settings["globalconfig"].(string)
	if !filepath.IsAbs(user) || strings.Contains(user, "${") {
		return unknown
	}
	if !filepath.IsAbs(global) || strings.Contains(global, "${") {
		// A variable that is not set stays as it was written. Say which file
		// it is in.
		if decided, escape := decidedByEnv(user); decided {
			return scriptAnswer{file: user, escape: escape}
		}
		return unknown
	}

	listing, ok := ask()
	if !ok {
		return unknown
	}
	files, ok := listedFiles(listing, cache)
	if !ok {
		return unknown
	}
	for _, file := range files {
		if !filepath.IsAbs(file) || !regular(file) {
			return unknown
		}
	}
	// npm does not list a file that sets nothing but the place of another.
	for _, file := range []string{user, global} {
		if _, err := os.Lstat(file); err != nil {
			continue
		}
		if !regular(file) {
			return unknown
		}
		files = append(files, file)
	}
	for _, file := range files {
		if decided, escape := decidedByEnv(file); decided {
			return scriptAnswer{file: file, escape: escape}
		}
	}
	return scriptAnswer{known: true}
}

var (
	layerLine      = regexp.MustCompile(`^; "([a-z]+)" config from (.*)$`)
	userconfigLine = regexp.MustCompile(`^(; )?userconfig\s*=`)
)

// listedFiles are the operator's files that npm's plain listing names. A file
// can add lines to the listing (npm prints a quoted key as it is), so no rule
// depends on where a line stands, and a line more can only end in no answer.
func listedFiles(listing, cache string) (files []string, ok bool) {
	quoted, _ := json.Marshal(cache)
	header, canary := false, false
	for line := range strings.Lines(listing) {
		line = strings.TrimSuffix(line, "\n")
		switch {
		case line == `; "cli" config from command line options`:
			header = true
			continue
		case line == "cache = "+string(quoted):
			canary = true
			continue
		case userconfigLine.MatchString(line):
			// The place of the user file was itself set by a file.
			return nil, false
		}
		if m := layerLine.FindStringSubmatch(line); m != nil {
			switch m[1] {
			case "builtin", "user", "global":
				files = append(files, m[2])
			case "env", "default":
			default:
				return nil, false
			}
		}
	}
	return files, header && canary
}

func regular(file string) bool {
	info, err := os.Stat(file)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(file)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

var (
	homeReference = regexp.MustCompile(`\$\{HOME\??\}`)
	// The escapes that stand for one fixed character, neither "$" nor "{".
	plainEscape = regexp.MustCompile(`\\[\\nrt"/bf;#]`)
	plainKey    = regexp.MustCompile(`^[A-Za-z0-9_@/:.~-]+$`)
)

// decidedByEnv reports whether a variable of the caller can decide the script
// policy through an npm configuration file. npm replaces ${NAME} in a key and
// in a value after it split the file into settings, so a reference reaches the
// setting of its own line and nothing else: a credential or a registry taken
// from the environment says nothing about scripts. A reference in a key, or in
// a setting that is the policy or chooses the files npm reads, does.
//
// An escape npm could decode into a reference counts as one, and escape says
// so. ${HOME} is the operator's home, which the question sets itself.
func decidedByEnv(file string) (decided, escape bool) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return true, false
	}
	for _, line := range strings.FieldsFunc(string(raw), func(r rune) bool { return r == '\n' || r == '\r' }) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == ';' || line[0] == '#' {
			continue
		}
		rest := homeReference.ReplaceAllString(line, "")
		reference := strings.Contains(rest, "${")
		escaped := strings.Contains(plainEscape.ReplaceAllString(rest, ""), `\`)
		if !reference && !escaped {
			continue
		}
		key, _, _ := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if plainKey.MatchString(key) && !decidesPolicy(key) {
			continue
		}
		return true, !reference
	}
	return false, false
}

// decidesPolicy reports whether a setting of a configuration file is the
// script policy or chooses the files npm reads it from.
func decidesPolicy(key string) bool {
	if _, policy := narrowing[key]; policy {
		return true
	}
	switch key {
	case "userconfig", "globalconfig", "prefix", "global", "local", "location":
		return true
	}
	return false
}

// projectNpm is the npm that runs the command. Behind a version manager's shim
// the manager says which one that is for the directory of the command: asked
// elsewhere it could name another installation.
func (c *command) projectNpm() (gate.Delegate, bool) {
	npm, refusal := c.FindDelegate("npm")
	if refusal != nil {
		return npm, false
	}
	if npm.Argv0 == "" {
		path, err := filepath.Abs(c.Path(npm.Path))
		return gate.Delegate{Path: path}, err == nil
	}
	cmd, finish := c.DelegateCommand(context.Background(), gate.Delegate{Path: npm.Path}, "which", "npm")
	defer finish()
	var out bytes.Buffer
	cmd.Stdout = &out
	if gate.Bounded(cmd, questionLimit) != 0 {
		return npm, false
	}
	path := strings.TrimSuffix(out.String(), "\n")
	info, err := os.Stat(path)
	return gate.Delegate{Path: path}, filepath.IsAbs(path) && err == nil && info.Mode().IsRegular()
}
