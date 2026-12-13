package ecoaudit

import (
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

const (
	covered     = "covered by the workspace root's lockfile"
	outOfStep   = "workspace member manifest out of step with the workspace root's lockfile: these npm dependencies are not audited"
	unresolved  = "workspace member declares a dependency the workspace root's lockfile does not resolve: these npm dependencies are not audited"
	rootSelects = "workspace root npm configuration may select workspaces, so its audit may not read this member: these npm dependencies are not audited"
	rootNotOK   = "workspace root npm-audit did not produce an ok result: these npm dependencies are not audited"
)

var sections = []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"}
var packageName = regexp.MustCompile(`^(@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*$`)

type lockIndex struct {
	members  map[string]object
	resolved map[string]bool
}

func nonLink(m object) bool {
	link, present := m["link"]
	return m != nil && (!present || link == false)
}

func inModules(path string) bool { return strings.Contains("/"+path, "/node_modules/") }

func indexLock(raw []byte) lockIndex {
	lock := obj(document(raw))
	version := lock["lockfileVersion"]
	if version != json.Number("2") && version != json.Number("3") {
		return lockIndex{}
	}
	packages := obj(lock["packages"])
	idx := lockIndex{make(map[string]object), make(map[string]bool)}
	for key, v := range packages {
		if !inModules(key) {
			continue
		}
		entry := obj(v)
		// An explicit empty target links to packages[""], the root package.
		// It resolves a dependency but cannot name a workspace member.
		target, hasTarget := entry["resolved"].(string)
		local := obj(packages[target])
		linked := entry["link"] == true && hasTarget && nonLink(local)
		if linked && target != "" && strings.HasPrefix(key, "node_modules/") {
			idx.members[target] = local
		}
		// Keep even invalid records in the index. The nearest matching record
		// shadows a hoisted one regardless of whether it resolves.
		idx.resolved[key] = (nonLink(entry) && str(entry["version"]) != "") || (linked && !inModules(target))
	}
	return idx
}

func inStep(manifest, entry object) bool {
	if manifest == nil {
		return false
	}
	if name := manifest["name"]; name != nil {
		s, ok := name.(string)
		if !ok {
			return false
		}
		if stored, ok := entry["name"].(string); ok && stored != s {
			return false
		}
	}
	for _, section := range sections {
		m, e := obj(manifest[section]), obj(entry[section])
		if (manifest[section] != nil && m == nil) || (entry[section] != nil && e == nil) {
			return false
		}
		for name, raw := range m {
			spec, ok := raw.(string)
			if !ok {
				return false
			}
			if e[name] == spec {
				continue
			}
			// npm can fold a regular dependency into its optional declaration.
			optional, ok := obj(manifest["optionalDependencies"])[name].(string)
			if section != "dependencies" || !ok || obj(entry["optionalDependencies"])[name] != optional {
				return false
			}
		}
	}
	for _, key := range []string{"bundleDependencies", "bundledDependencies"} {
		switch list := manifest[key].(type) {
		case nil, bool:
		case []any:
			a, okA := entry["bundleDependencies"].([]any)
			b, okB := entry["bundledDependencies"].([]any)
			if entry["bundleDependencies"] != nil && !okA || entry["bundledDependencies"] != nil && !okB {
				return false
			}
			for _, v := range list {
				name, ok := v.(string)
				if !ok {
					return false
				}
				_, dep := obj(entry["dependencies"])[name]
				if !dep && !slices.Contains(a, v) && !slices.Contains(b, v) {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

func (idx lockIndex) resolves(rel, name string) bool {
	if !packageName.MatchString(name) {
		return false
	}
	for dir := rel; ; dir = filepath.Dir(dir) {
		key := "node_modules/" + name
		if dir != "." {
			key = dir + "/" + key
		}
		if valid, present := idx.resolved[key]; present {
			return valid
		}
		if dir == "." {
			return false
		}
	}
}

func (idx lockIndex) classify(rel string, manifest object, ok, scopeOK bool) string {
	entry := idx.members[rel]
	if entry == nil {
		return ""
	}
	if !inStep(manifest, entry) {
		return outOfStep
	}
	for _, section := range sections {
		for name := range obj(manifest[section]) {
			if section == "peerDependencies" && obj(obj(manifest["peerDependenciesMeta"])[name])["optional"] == true {
				continue
			}
			if !idx.resolves(rel, name) {
				return unresolved
			}
		}
	}
	if !scopeOK {
		return rootSelects
	}
	if !ok {
		return rootNotOK
	}
	return covered
}

// Conservative by design. Only inspect keys, never values, and never print
// any part of the project's npm configuration.
func maySelect(raw []byte) bool {
	for _, line := range bytes.FieldsFunc(raw, func(r rune) bool { return r == '\n' || r == '\r' }) {
		key, _, _ := bytes.Cut(line, []byte("="))
		if bytes.Contains(bytes.ToLower(key), []byte("workspace")) || bytes.ContainsAny(key, "\\$") {
			return true
		}
	}
	return false
}

func readRegular(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fs.ErrInvalid
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func present(path string) bool {
	_, err := os.Lstat(path)
	return !os.IsNotExist(err)
}

func candidate(base, rel string) bool {
	if !fs.ValidPath(rel) || rel == "." || strings.ContainsRune(rel, 0) {
		return false
	}
	dir := base
	for _, part := range strings.Split(rel, "/") {
		dir = filepath.Join(dir, part)
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			return false
		}
	}
	manifest, err := os.Lstat(filepath.Join(dir, "package.json"))
	if err != nil || !manifest.Mode().IsRegular() {
		return false
	}
	for _, name := range []string{"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"} {
		if present(filepath.Join(dir, name)) {
			return false
		}
	}
	return true
}

// Stop at the nearest lockfile, even one we cannot use. Never fall through
// a bad shrinkwrap to a sibling package-lock or to a more distant root.
func enclosing(base, member string) (string, string) {
	for dir := filepath.Dir(member); ; dir = filepath.Dir(dir) {
		for _, name := range []string{"npm-shrinkwrap.json", "package-lock.json"} {
			file := filepath.Join(base, dir, name)
			if present(file) {
				return dir, file
			}
		}
		if dir == "." {
			return "", ""
		}
	}
}

type workspace struct {
	lockIndex
	scopeOK bool
}

// CoverWorkspaces updates only unsupported npm rows. Keep original root
// statuses independent of the order in which the members are visited.
func CoverWorkspaces(base string, rows []Row) {
	statuses := map[string]string{}
	for _, row := range rows {
		if row.Scanner == "npm-audit" {
			statuses[row.Root] = row.Status
		}
	}
	roots := map[string]workspace{}
	for i := range rows {
		row := &rows[i]
		if row.Scanner != "npm-audit" || row.Status != "unsupported" || !candidate(base, row.Root) {
			continue
		}
		dir, file := enclosing(base, row.Root)
		if file == "" {
			continue
		}
		ws, ok := roots[file]
		if !ok {
			raw, _ := readRegular(file)
			ws.lockIndex = indexLock(raw)
			rc, err := readRegular(filepath.Join(base, dir, ".npmrc"))
			ws.scopeOK = os.IsNotExist(err) || err == nil && !maySelect(rc)
			roots[file] = ws
		}
		rel := strings.TrimPrefix(row.Root, dir+"/")
		if ws.members[rel] == nil {
			continue
		}
		raw, _ := readRegular(filepath.Join(base, row.Root, "package.json"))
		note := ws.classify(rel, obj(document(raw)), statuses[dir] == "ok", ws.scopeOK)
		row.Note = &note
		if note == covered {
			row.Status = "covered"
			row.CoveredBy = dir
		}
	}
}
