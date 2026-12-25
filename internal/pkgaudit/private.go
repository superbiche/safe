package pkgaudit

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/privtrust"
)

// The private lane. A name in a namespace the operator registered is trusted
// like a local artifact when the package manager would fetch it from the
// registry's own origin. It is never asked of a public service: what they know
// under that name is another package, and the question tells them that this one
// exists. So the lane decides one thing, where the package comes from, by
// asking the manager itself or by controlling its sources. safe never reads,
// keeps or passes on a credential of a registry.

// Exit statuses of the lane.
const (
	exitPrivate      = 18 // from its registry: installs, and never counts as clean
	exitPrivateAsk   = 19 // the operator decides
	exitPrivateBlock = exitBlock
)

// privateView is what the operator registered, nil when there is nothing. A
// list of signers that cannot be read is an error: without it every followed
// namespace would be public again, without a word.
func (a *Auditor) privateView() (*privtrust.View, error) {
	view, err := privtrust.Load(privtrust.StoresForConfigRoot(a.host.Roots.Config))
	if err != nil {
		return nil, fmt.Errorf("the private-registry trust stores are malformed (%w) — repair them at an operator terminal; nothing was decided", err)
	}
	exists := func(name string) bool {
		_, err := os.Lstat(a.runStore(name))
		return !errors.Is(err, os.ErrNotExist)
	}
	if !exists("private-follow-state.json") && !exists("private-registries.json") {
		return nil, nil
	}
	return view, nil
}

// registeredAs is an ecosystem's name in the private-registry stores.
func registeredAs(ecosystem string) string {
	if ecosystem == "php" {
		return "composer"
	}
	return ecosystem
}

func isPrivate(m privtrust.Match) bool { return m.Lane == "private" || m.Lane == "conflict" }

// A privateAnswer is what the lane says of one name.
type privateAnswer struct {
	name, version string
	code          int
	decision      string
	detail        string
	hint          string
	match         *privtrust.Match // the registry behind it, when one is named
	line          string           // the audit line of an artifact that installs
}

func (p privateAnswer) verdict() string {
	switch p.code {
	case exitPrivate:
		return "PRIVATE"
	case exitPrivateBlock:
		return "BLOCK"
	}
	return "WARN"
}

func (p privateAnswer) document(ecosystem string) map[string]any {
	registry := map[string]any{"decision": p.decision, "detail": p.detail, "hint": p.hint}
	if p.match != nil {
		sources := []string{}
		for _, source := range p.match.Sources {
			kind := source.Kind
			if source.Host != "" {
				kind += ":" + source.Host
			}
			sources = append(sources, kind)
		}
		registry["origin"], registry["registry"], registry["sources"] = p.match.Origin, strings.Join(p.match.RegistryIDs, ","), sources
	}
	if p.line != "" {
		registry["audit_extra"] = p.line
	}
	d := map[string]any{
		"package": p.name, "ecosystem": ecosystem, "resolved_versions": []string{p.version}, "verdict": p.verdict(), "private_registry": registry,
	}
	if p.code == exitPrivateBlock {
		d["block"] = map[string]any{"class": "private", "detail": p.detail}
	}
	return d
}

// finish logs an answer, says it, and gives the exit status.
func (a *Auditor) finish(ecosystem string, gate, asJSON bool, p privateAnswer) int {
	document := p.document(ecosystem)
	event := map[string]any{"ts": a.stamp(), "event": "private_registry", "safe_version": a.host.Version}
	for name, value := range document {
		event[name] = value
	}
	a.log(event)
	spec := laneredact.Text(redactCredentials(p.name + "@" + p.version))
	if p.code == exitPrivate {
		a.host.Errorf("[safe audit] ALLOWED_VIA_PRIVATE_REGISTRY: %s — %s", spec, audittool.Clean(redactCredentials(p.detail)))
	} else {
		a.host.Errorf("safe audit: %s — %s", spec, audittool.Clean(redactCredentials(p.detail)))
		if p.hint != "" {
			a.host.Errorf("safe audit: %s", audittool.Clean(redactCredentials(p.hint)))
		}
	}
	if gate {
		document["gate_exit"] = p.code
		a.giveResult(document)
		return p.code
	}
	if asJSON {
		line, _ := jsonLine(document)
		a.host.Stdout.Write(line) //nolint:errcheck
	} else {
		fmt.Fprintf(a.host.Stdout, "[safe audit] checking %s (%s, private registry)\n\nVERDICT: %s\n", spec, ecosystem, p.verdict())
	}
	switch p.code {
	case exitPrivate:
		return exitGO
	case exitPrivateBlock:
		return exitBlock
	}
	return exitWarn
}

// auditLine is the record of one artifact that installs from its registry.
func auditLine(m privtrust.Match, name, version, route, command string) string {
	line := fmt.Sprintf("registry=%s origin=%s name=%s version=%s", strings.Join(m.RegistryIDs, ","), m.Origin, name, version)
	if route != "" {
		line += " route=" + route
	}
	if command != "" {
		line += " command=" + command
	}
	return audittool.Clean(line)
}

var schemed = regexp.MustCompile(`\A([A-Za-z][A-Za-z0-9+.-]*://)([^/]*@)?([^/]*)(.*)\z`)

// sourceLabel is a source as it can be printed. A URL can hold a credential
// in its user, its query and its fragment: none of them is ever shown.
func sourceLabel(source string) string {
	if source == "" {
		return "its default registry"
	}
	source = sourceURL(source)
	source, _, _ = strings.Cut(source, "#")
	source, _, _ = strings.Cut(source, "?")
	if m := schemed.FindStringSubmatch(source); m != nil {
		source = m[1] + m[3] + m[4]
	} else if at := strings.LastIndexByte(source, '@'); at >= 0 {
		source = source[at+1:]
	}
	return laneredact.Text(strings.TrimRight(source, "/"))
}

const (
	overrideHint = "; an operator may type the override at an interactive terminal"
	confirmHint  = "; an operator may confirm at an interactive terminal"
)

func ask(decision, detail, hint string) *privateAnswer {
	return &privateAnswer{code: exitPrivateAsk, decision: decision, detail: detail, hint: hint}
}

func crossRegistry(detail, hint string) *privateAnswer {
	return &privateAnswer{code: exitPrivateBlock, decision: "private_cross_registry", detail: detail, hint: hint + overrideHint}
}

func (p *privateAnswer) about(name, version string) *privateAnswer {
	p.name, p.version = name, version
	return p
}

// blocked is the answer of this machine's own blocklist, nil when the name is
// not in it. A list nobody can read is not "not blocked".
func (a *Auditor) blocked(ecosystem, name, version string) *privateAnswer {
	blocks := a.blocklist()
	if !blocks.readable {
		return ask("blocklist_unreadable", "this host's blocklist could not be read ("+blocks.path+
			"), so whether it names this package is unknown (local audit-infrastructure breakage, not a package finding)",
			"repair or remove that file, then retry").about(name, version)
	}
	if reason := blocks.reason(ecosystem, name); reason != "" {
		p := &privateAnswer{code: exitPrivateBlock, decision: "blocklist", detail: "this host's blocklist names it (" + reason + ")"}
		return p.about(name, version)
	}
	return nil
}

// privateLane answers for a name the operator registered. private is false for
// every other name: the public audit then goes on.
func (a *Auditor) privateLane(q *question) (code int, private bool) {
	switch q.ecosystem {
	case "npm", "go", "python", "php":
	default:
		return 0, false
	}
	view, err := a.privateView()
	if err != nil {
		return a.host.Refuse(exitInfrastructure, "safe audit: %v", err), true
	}
	if view == nil {
		return 0, false
	}
	m := view.Match(registeredAs(q.ecosystem), cmp.Or(q.called, q.name))
	if !isPrivate(m) {
		return 0, false
	}
	p := a.privatePackage(view, q, m)
	if q.addressed {
		p.about(q.called, redactCredentials(strings.TrimLeft(strings.TrimPrefix(q.spec, q.called), " @")))
	} else if p.name == "" {
		p.about(q.name, q.version)
	}
	if m.Lane == "private" && p.name == cmp.Or(q.called, q.name) {
		p.match = &m
	}
	return a.finish(q.ecosystem, q.gate, q.json, *p), true
}

func conflict(m privtrust.Match) *privateAnswer {
	return ask("private_registry_conflict",
		"two trusted sources declare this name private on different origins ("+strings.Join(m.Origins, ", ")+")",
		"remove one registry (safe run private-registry list) or fix the publishing origin"+confirmHint)
}

func (a *Auditor) privatePackage(view *privtrust.View, q *question, m privtrust.Match) *privateAnswer {
	if m.Lane == "conflict" {
		return conflict(m)
	}
	if q.ecosystem == "php" {
		return ask("private_route_unmodelled", "which repository Composer would take this private name from is in the project's own configuration, which only the project lane reads",
			"require it in its project"+confirmHint)
	}
	if !exactVersion(q.ecosystem, q.version) {
		return ask("private_version_not_exact", "private packages install by exact version only", "pin one exact version (no ranges, tags or latest)")
	}
	if q.ecosystem == "npm" {
		q.version = strings.TrimPrefix(q.version, "v")
	}
	if p := a.blocked(q.ecosystem, q.name, q.version); p != nil {
		return p
	}
	route := ""
	var p *privateAnswer
	switch q.ecosystem {
	case "npm":
		p = a.privateNpm(view, q, m)
	case "go":
		route, p = a.privateModule(q, m)
	default:
		p = a.privatePython(q, m)
	}
	if p != nil {
		return p
	}
	line := auditLine(m, q.name, q.version, route, "")
	return &privateAnswer{code: exitPrivate, decision: "ALLOWED_VIA_PRIVATE_REGISTRY", detail: line, line: line}
}

// unasked is the answer when the package manager did not say where it would
// go.
func unasked(err error, what string) *privateAnswer {
	if err == audittool.ErrRelativeManager {
		return ask("private_registry_unreachable", what+": "+err.Error()+", which was not started", audittool.RelativeManagerHint+confirmHint)
	}
	return ask("private_registry_unreachable", what+" — audit-infrastructure breakage, not a package finding", "rerun install.sh"+confirmHint)
}

func (a *Auditor) privateNpm(view *privtrust.View, q *question, m privtrust.Match) *privateAnswer {
	if q.selection.installer == "bun" {
		return ask("private_route_unmodelled", "bun reads its own registry configuration, which the private-registry lane does not model",
			"install it with npm, or an operator may confirm at an interactive terminal")
	}
	scope, _, _ := strings.Cut(q.name, "/")
	registry, err := a.scopeRegistry(q.selection, scope)
	if err != nil {
		return unasked(err, "npm could not report its registry for "+scope)
	}
	if registry == "" || !privtrust.UnderOrigin(registry, m.Origin) {
		return crossRegistry("npm would fetch this private name from "+sourceLabel(registry)+", not from its private registry "+m.Origin,
			"map the scope to the private registry ("+scope+":registry="+m.Origin+"/ in .npmrc)")
	}
	if lock := a.lead.ArtifactLockfile; lock != "" && isFile(lock) {
		_, p := a.lockedPrivates(view, lock, readJSON(q.selection.project("package.json")), q.name)
		return p
	}
	return nil
}

// indexURL is the address of a Python index. uv can name one, as name=URL.
func indexURL(source string) string {
	source = sourceURL(source)
	if name, url, ok := strings.Cut(source, "="); ok && url != "" && indexName.MatchString(name) {
		return url
	}
	return source
}

var indexName = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9._-]*\z`)

func (a *Auditor) privatePython(q *question, m privtrust.Match) *privateAnswer {
	sources := q.selection.registry
	switch {
	// Only these commands run with every configuration file and variable
	// turned off, so that the command line holds all the sources there are.
	case !q.isolated:
		return ask("private_route_unmodelled",
			"this install route reads package sources safe does not control (only pip install and uv pip install of explicit specs run with their configuration switched off)",
			"install it with pip install / uv pip install --index-url "+m.Origin+"/simple <name>==<version>"+confirmHint)
	case q.uvConfig:
		return ask("private_route_unmodelled", "uv --config-file selects a configuration the private-registry lane does not model",
			"drop --config-file for this install"+confirmHint)
	case q.findLinks:
		return crossRegistry("a find-links source is selected; the installer may take this private name's files from it instead of the private index",
			"drop --find-links for this install")
	case slices.Contains(sources, noIndex):
		return crossRegistry("--no-index ignores every index, so the private registry is not where the installer would resolve this name",
			"install from the private index without --no-index")
	case !slices.ContainsFunc(sources, func(s string) bool { return privtrust.UnderOrigin(indexURL(s), m.Origin) }):
		return crossRegistry("no argv index serves the private registry "+m.Origin+
			"; this install runs with its configuration switched off, so the installer would resolve this private name elsewhere",
			"install with --index-url "+m.Origin+"/simple")
	}
	return a.namesake(q.name, sources, m.Origin)
}

// namesake asks the other indexes of the command, and PyPI, whether they
// serve the name too: the installer takes the highest version of all of them.
func (a *Auditor) namesake(name string, sources []string, origin string) *privateAnswer {
	name = privtrust.NormalizeName("python", name)
	serves := func(index string) *privateAnswer {
		return crossRegistry(sourceLabel(index)+" also serves this private name — the installer could take that one instead (dependency confusion)",
			"drop that index for this install")
	}
	var indexes []string
	for _, source := range sources {
		url := strings.TrimSuffix(indexURL(source), "/")
		if privtrust.UnderOrigin(url, origin) {
			continue
		}
		if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
			return serves(url)
		}
		if !slices.Contains(indexes, url) {
			indexes = append(indexes, url)
		}
	}
	if public := "https://pypi.org/simple"; !slices.Contains(indexes, public) {
		indexes = append(indexes, public)
	}
	for _, index := range indexes {
		status, err := a.downloadURL(index+"/"+name+"/", "-sS", "--max-time", "10", "-o", "/dev/null", "-w", "%{http_code}")
		if err != nil {
			status = nil
		}
		switch string(status) {
		case "404", "410":
		case "200":
			return serves(index)
		default:
			return ask("private_registry_unreachable", "the namesake probe of "+sourceLabel(index)+" failed — audit-infrastructure breakage, not a package finding",
				"retry when it is reachable"+confirmHint)
		}
	}
	return nil
}

// A privateLine is one artifact in the result of a project command.
type privateLine struct {
	Package string `json:"package"`
	Extra   string `json:"extra"`
}

// allowed ends a project command that touches private names. All of them come
// from their registry.
func (a *Auditor) allowed(lines []privateLine) int {
	if len(lines) == 0 {
		return exitGO
	}
	if a.lead.ResultOut != "" {
		data, err := jsonfile.Encode(map[string]any{"gate_exit": exitPrivate, "private_registry_lines": lines})
		if err != nil || os.WriteFile(a.lead.ResultOut, data, 0o600) != nil {
			os.Remove(a.lead.ResultOut)
		}
	}
	return exitPrivate
}
