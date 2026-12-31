package pkgaudit

import (
	"errors"
	"os"
	"strings"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/strictjson"
)

// LocalBlock lets a consumer of signed evidence check its own policy without
// running an audit or exposing the local entry in a shared document.
func (a *Auditor) LocalBlock(ecosystem, name string) (bool, error) {
	b := a.blocklist()
	if !b.readable {
		return false, errors.New("unreadable blocklist")
	}
	if ecosystem == "composer" {
		ecosystem = "php"
	}
	return b.reason(ecosystem, name) != "", nil
}

// blocklist is one reading of the operator's blocklist. It is read once: the
// document that was checked is the one that answers.
type blocklist struct {
	path     string
	packages map[string]any
	readable bool
}

func (a *Auditor) blocklist() *blocklist {
	if a.blocks == nil {
		a.blocks = &blocklist{path: a.runStore("blocked.json")}
		a.blocks.packages, a.blocks.readable = readBlocklist(a.blocks.path)
	}
	return a.blocks
}

// readBlocklist refuses a file that exists and is not exactly a blocklist: it
// must never read as "not blocked". A repeated member is refused too, since
// the second one would hide the first.
func readBlocklist(path string) (map[string]any, bool) {
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil, true // nothing was ever blocked here
	}
	raw, err := jsonfile.ReadRegular(path)
	if err != nil || strictjson.ExactDocument(raw) != nil {
		return nil, false
	}
	document, err := decode(raw)
	root, isObject := document.(map[string]any)
	if err != nil || !isObject {
		return nil, false
	}
	packages, isObject := root["packages"].(map[string]any)
	if !isObject {
		return nil, root["packages"] == nil
	}
	for _, entry := range packages {
		if _, isObject := entry.(map[string]any); !isObject {
			return nil, false
		}
	}
	return packages, true
}

// reason is why a package is blocked, empty when it is not. An entry names a
// package, or every package of a scope. Python names compare under PEP 503
// normalization and Packagist names in lower case.
func (b *blocklist) reason(ecosystem, name string) string {
	keys := []string{name}
	if scope, _, ok := strings.Cut(name, "/"); ok && strings.HasPrefix(name, "@") {
		keys = append(keys, scope+"/*")
	}
	for _, key := range keys {
		if entry, ok := b.packages[key]; ok {
			return blockReason(entry)
		}
	}
	var normal func(string) string
	switch ecosystemName(ecosystem) {
	case "python":
		normal = func(s string) string { return privtrust.NormalizeName("python", s) }
	case "php":
		normal = strings.ToLower
	default:
		return ""
	}
	want := normal(name)
	for _, key := range sortedKeys(b.packages) {
		if normal(key) == want {
			return blockReason(b.packages[key])
		}
	}
	return ""
}

func blockReason(entry any) string {
	if reason := text(member(entry, "reason")); strings.TrimSpace(reason) != "" {
		return reason
	}
	return "blocked"
}
