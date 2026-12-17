package runstore

import (
	"encoding/json"
	"errors"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/strictjson"
)

var scriptVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$`)

// ScriptGrant is the snapshot already reviewed by the operator. Keep the
// script object as JSON, including the registry's order and empty {}.
type ScriptGrant struct {
	Version   string          `json:"version"`
	SHA       string          `json:"sha"`
	Ecosystem string          `json:"ecosystem"`
	Added     string          `json:"added"`
	Scripts   json.RawMessage `json:"scripts"`
}

func lifecycle(hook string) bool {
	switch hook {
	case "preinstall", "install", "postinstall", "prepare":
		return true
	}
	return false
}

func (g ScriptGrant) valid(name string) bool {
	pkg := runcli.ParsePackage("npm", name)
	if pkg.Role != "bare" || pkg.Name != name || g.Ecosystem != "npm" || !scriptVersion.MatchString(g.Version) || g.SHA == "" || !utf8.ValidString(g.SHA) {
		return false
	}
	if _, err := time.Parse(time.DateOnly, g.Added); err != nil {
		return false
	}
	scripts, err := strictjson.ParseObject(g.Scripts)
	if err != nil || !utf8.Valid(g.Scripts) {
		return false
	}
	for hook, cmd := range scripts {
		if !lifecycle(hook) || cmd[0] != '"' {
			return false
		}
	}
	return true
}

// ErrScriptName means a removal matched neither a stored key nor a valid name.
var ErrScriptName = errors.New("invalid scripts-allow package name")

// PrepareScripts edits only the supplied snapshot. A nil grant revokes the
// exact legacy key or its normalized spelling. No registry or terminal I/O.
func PrepareScripts(raw []byte, name string, grant *ScriptGrant) (Edit, error) {
	doc, p, err := decode(raw)
	if err != nil {
		return Edit{}, err
	}
	if name == "" || !utf8.ValidString(name) {
		return Edit{}, ErrScriptName
	}
	if grant == nil {
		name = p.remove(name)
		if name == "" {
			return Edit{}, ErrScriptName
		}
	} else {
		if !grant.valid(name) {
			return Edit{}, errInvalid
		}
		if err := p.put(name, grant); err != nil {
			return Edit{}, err
		}
	}
	doc["packages"], err = p.encode()
	if err != nil {
		return Edit{}, err
	}
	return Edit{Document: doc, Key: name, Count: len(p.rows)}, nil
}
