package gate

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/runhistory"
	"github.com/superbiche/safe/internal/strictjson"
)

// Store is the path of one of the operator's stores.
func (g *Gate) Store(name string) string { return g.Host.Roots.Config + "/run/" + name }

// readStore reads a store. A store that is missing, malformed or holds a
// member twice grants nothing.
func (g *Gate) readStore(name string) any {
	raw, err := jsonfile.ReadRegular(g.Store(name))
	if err != nil || strictjson.ExactDocument(raw) != nil {
		return nil
	}
	var doc any
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	return doc
}

// Config is a setting of the operator's run configuration, nil when it is not
// set.
func (g *Gate) Config(path ...string) any { return Member(g.readStore("config.json"), path...) }

// Member is a member of a JSON document by its exact name, nil without one.
func Member(doc any, path ...string) any {
	for _, name := range path {
		object, _ := doc.(map[string]any)
		doc = object[name]
	}
	return doc
}

// Text is a JSON string or number as text, empty for anything else.
func Text(value any) string {
	switch value := value.(type) {
	case string:
		return value
	case float64:
		return strconv.FormatFloat(value, 'f', -1, 64)
	}
	return ""
}

// CanonicalEcosystem is the one name under which a grant and an audit compare
// equal.
func CanonicalEcosystem(name string) string {
	switch name {
	case "py", "python", "uv", "pip", "pipx", "pypi":
		return "python"
	case "npm", "bun":
		return "npm"
	}
	return name
}

// Grantable reports whether host-allow holds grants for an ecosystem.
func Grantable(ecosystem string) bool {
	name := CanonicalEcosystem(ecosystem)
	return name == "npm" || name == "python"
}

// HostPinned reports whether the operator's host-allow store holds this exact
// package version.
func (g *Gate) HostPinned(ecosystem, spec string) bool {
	name, version := SplitSpec(spec)
	if name == "" || version == "" || !Grantable(ecosystem) {
		return false
	}
	entry := Member(g.readStore("host-allow.json"), "packages", name)
	granted := Text(Member(entry, "ecosystem"))
	if granted == "" {
		granted = "npm"
	}
	return Text(Member(entry, "version")) == version && CanonicalEcosystem(granted) == CanonicalEcosystem(ecosystem)
}

// ScriptGrant is the version of an npm package whose install scripts the
// operator allows, empty without one.
func (g *Gate) ScriptGrant(name string) string {
	entry := Member(g.readStore("scripts-allow.json"), "packages", name)
	if ecosystem := Text(Member(entry, "ecosystem")); ecosystem != "" && ecosystem != "npm" {
		return ""
	}
	return Text(Member(entry, "version"))
}

// ScriptGrants are the npm packages whose install scripts the operator allows,
// as name@version, sorted.
func (g *Gate) ScriptGrants() []string {
	packages, _ := Member(g.readStore("scripts-allow.json"), "packages").(map[string]any)
	var specs []string
	for name := range packages {
		if version := g.ScriptGrant(name); version != "" {
			specs = append(specs, name+"@"+version)
		}
	}
	slices.Sort(specs)
	return specs
}

var wholeNumber = regexp.MustCompile(`^[0-9]{1,6}$`)

// StaleGO reports whether an audit that ran out of time can stand on an
// earlier clean one: the same version, from the same source, not too old. A
// tolerated warning is not a clean audit.
func (g *Gate) StaleGO(ecosystem, spec string) bool {
	name, version := SplitSpec(spec)
	if name == "" || version == "" {
		return false
	}
	ecosystem = receiptEcosystem(ecosystem)
	receipt := Member(g.readStore("install-known.json"), "packages", ecosystem+":"+name)
	if Text(Member(receipt, "version")) != version || Text(Member(receipt, "verdict")) != "GO" {
		return false
	}
	source := g.EffectiveSource(name, ecosystem)
	if source == "" {
		g.errorf("safe gate: effective-sources unavailable — stale-evidence reuse disabled, run safe doctor")
		return false
	}
	recorded := Text(Member(receipt, "source"))
	if recorded == "" {
		recorded = "implicit-default"
	}
	if recorded != source {
		return false
	}
	days := 30
	if ttl := Text(g.Config("install", "auto_allow_ttl_days")); wholeNumber.MatchString(ttl) {
		days, _ = strconv.Atoi(ttl)
	}
	first, ok := stamp(Text(Member(receipt, "first_allowed")))
	return ok && time.Since(first) <= time.Duration(days)*24*time.Hour
}

func stamp(text string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05-0700", "2006-01-02 15:04:05", time.DateOnly} {
		if at, err := time.ParseInLocation(layout, text, time.Local); err == nil {
			return at, true
		}
	}
	return time.Time{}, false
}

// receiptEcosystem is the auditor's name for an ecosystem in its receipts.
func receiptEcosystem(name string) string {
	switch name {
	case "cargo":
		return "rust"
	case "composer":
		return "php"
	case "pip", "uv":
		return "python"
	}
	return name
}

// EffectiveSource asks the auditor which source the installer would use, in
// the words of its receipts. How a source follows from words, environment and
// configuration is known in one place, the auditor. Empty when it cannot tell.
func (g *Gate) EffectiveSource(name, ecosystem string) string {
	args := append([]string{"effective-sources", name, "--ecosystem", ecosystem}, g.Selectors.source()...)
	out, err := g.Auditor(context.Background(), args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimRight(string(out), "\n")
}

// Log records a decision of the gate. A log that cannot be written never
// changes what the gate does.
func (g *Gate) Log(ecosystem, spec, decision, extra string) {
	context := "non-tty"
	if g.Host.OperatorTerminal() {
		context = "interactive"
	}
	runhistory.Append(g.Host.Roots.Data+"/run/audit.log", "audit", []string{
		time.Now().Format("2006-01-02T15:04:05-07:00"), "install:" + ecosystem, spec, "GATE", context, decision, extra,
	})
}
