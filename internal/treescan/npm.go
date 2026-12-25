package treescan

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/projectlane"
)

// npmRegistry decides whose registry an audit of the project in dir asks.
//
// npm never reads the project's own .npmrc here. That file can leave
// dependencies out of the audit, and it can name a registry with a variable
// of the caller in its address, which npm would expand and send there. Only
// the operator's configuration applies, with one word of the project: that
// its registry is npm's public one.
//
// A scope can have a registry of its own when the operator registered every
// name of that scope as private: none of them is in what npm reads.
//
// ok is false when the project names another registry, or when its .npmrc
// cannot be read with certainty. Then nobody is asked: the operator's
// registry must not learn names that belong to the project's.
func npmRegistry(dir string, view *privtrust.View) (flags []string, ok bool) {
	raw, err := os.ReadFile(filepath.Join(dir, ".npmrc"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, true
	}
	if err != nil {
		return nil, false
	}
	for _, refusal := range projectlane.AdmitNpmrcWithPrivate(raw, view) {
		key := strings.ToLower(strings.TrimSuffix(refusal.Text, "[]"))
		if !otherSetting.MatchString(refusal.Text) || key == "registry" || strings.HasSuffix(key, ":registry") {
			return nil, false
		}
	}
	const public = projectlane.CanonicalRegistry
	registered := view.NpmNamespaces()
	for line := range strings.Lines(string(raw)) {
		key, value, _ := strings.Cut(line, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if key == "registry" {
			flags = []string{"--registry=" + public}
			continue
		}
		scope, ok := strings.CutSuffix(key, ":registry")
		if ok && strings.HasPrefix(scope, "@") && value != public && value+"/" != public && !slices.Contains(registered, scope+"/*") {
			return nil, false
		}
	}
	return flags, true
}

// otherSetting is the plain name of a non-registry setting. What the reader
// refuses under any other text may be a registry npm would find there.
var otherSetting = regexp.MustCompile(`^(//\S+|_?[A-Za-z][A-Za-z0-9-]*(\[\])?)$`)

// stageNpm writes the directory an npm audit runs in: the lockfile npm would
// read, without the private packages, and the manifest. Nothing else of the
// project is there.
func (p *private) stageNpm(dir string) (string, bool) {
	name := "npm-shrinkwrap.json" // npm prefers it
	if !regular(filepath.Join(dir, name)) {
		name = "package-lock.json"
	}
	lock, ok := p.lockfile(filepath.Join(dir, name))
	if !ok {
		return "", false
	}
	stage, err := os.MkdirTemp(p.dir, "audit.")
	if err != nil {
		return "", false
	}
	manifest := filepath.Join(dir, "package.json")
	if lock.dir != "" {
		manifest = filepath.Join(lock.dir, "package.json")
	}
	text, err := os.ReadFile(manifest)
	if errors.Is(err, fs.ErrNotExist) {
		// npm looks for a manifest in the directories above when there is none.
		text, err = []byte("{}\n"), nil
	}
	if err != nil || os.WriteFile(filepath.Join(stage, "package.json"), text, 0o600) != nil {
		return "", false
	}
	text, err = os.ReadFile(lock.path)
	if err != nil || os.WriteFile(filepath.Join(stage, name), text, 0o600) != nil {
		return "", false
	}
	return stage, true
}

func regular(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}
