package pkgaudit

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/verdict"
)

// The result document of an audit. The install gates, safe-run and the
// project lane read it.
type document struct {
	Timestamp        string             `json:"timestamp"`
	SourceIdentity   string             `json:"source_identity"`
	Spec             string             `json:"spec"`
	Package          string             `json:"package"`
	Op               string             `json:"op"`
	Ecosystem        string             `json:"ecosystem"`
	Installer        string             `json:"installer"`
	Verdict          string             `json:"verdict"`
	ResolvedVersions []string           `json:"resolved_versions"`
	Resolution       documentResolution `json:"resolution"`
	WarnCauses       []string           `json:"warn_causes"`
	Block            *verdict.Block     `json:"block"`
	HasInstallScript *bool              `json:"has_install_script"`
	Checks           documentChecks     `json:"checks"`
	Release          *documentRelease   `json:"release"`
	Socket           map[string]any     `json:"socket"`
	OSV              documentOSV        `json:"osv"`
	GateExit         *int               `json:"gate_exit,omitempty"`
}

type documentResolution struct {
	Status string `json:"status"`
	Method string `json:"method"`
	Source string `json:"source"`
	Range  string `json:"range"`
}

type documentChecks struct {
	Socket     string  `json:"socket"`
	OSV        string  `json:"osv"`
	Blocklist  string  `json:"blocklist"`
	ReleaseAge *string `json:"release_age"`
}

type documentRelease struct {
	CooldownDays      int      `json:"cooldown_days"`
	SecurityFixPolicy string   `json:"security_fix_policy"`
	Remediates        []string `json:"remediates"`
	CooldownWaived    bool     `json:"cooldown_waived"`
	AgeDays           *int     `json:"age_days"`
	Version           *string  `json:"version"`
	Published         *string  `json:"published"`
}

type documentOSV struct {
	osvAnswer
	Classification classification      `json:"classification"`
	Versions       []versionAdvisories `json:"versions"`
	KEV            struct {
		Read bool   `json:"read"`
		Note string `json:"note"`
	} `json:"kev"`
}

// some is a list that is written as one even when it is empty.
func some[T any](list []T) []T { return append([]T{}, list...) }

func given(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func (t *audit) resolutionStatus() string {
	if t.resolved.ok {
		return "ok"
	}
	return "unresolved"
}

func (t *audit) document() document {
	d := document{
		Timestamp: t.stamp(), SourceIdentity: t.q.source(), Spec: redactCredentials(t.q.spec), Package: redactCredentials(t.q.name), Op: t.q.op,
		Ecosystem: t.q.ecosystem, Installer: t.q.selection.installer, Verdict: t.Verdict,
		ResolvedVersions: some(t.resolved.versions),
		Resolution:       documentResolution{t.resolutionStatus(), t.resolved.method, t.resolved.source, t.resolved.asked},
		WarnCauses:       some(t.Causes), HasInstallScript: t.resolved.scripts,
		Checks: documentChecks{t.Lines.Socket, t.Lines.OSV, t.Lines.Block, given(t.Lines.Release)},
		Socket: t.socket.document(),
		OSV:    documentOSV{osvAnswer: t.osv, Classification: t.advisories, Versions: some(t.versions)},
	}
	if t.Block.Class != "" {
		d.Block = &verdict.Block{Class: t.Block.Class, Advisories: some(t.Block.Advisories)}
	}
	if t.Lines.Release != "" {
		d.Release = &documentRelease{
			CooldownDays: t.cooldown, SecurityFixPolicy: t.fixPolicy(), Remediates: some(t.fixes), CooldownWaived: t.ReleaseExempt,
			Version: given(t.ages.youngest), Published: given(audittool.Clean(t.ages.published)),
		}
		if t.ages.youngest != "" {
			age := t.ages.age(t.ages.youngest)
			d.Release.AgeDays = &age
		}
	}
	d.OSV.KEV.Read, d.OSV.KEV.Note = t.catalog != nil, t.kevNote
	return d
}

var notInAFileName = regexp.MustCompile(`[^0-9A-Za-z._-]`)

// keep writes the result document of the check and gives its path. A command
// that was told to create no store has nowhere to keep it.
func (t *audit) keep(data []byte) (string, error) {
	dir := t.dataDir() + "/checks"
	if _, err := os.Stat(dir); err != nil && t.noInit {
		return "", nil
	}
	name := strings.NewReplacer("@", "_at_", "/", "_", ":", "_", " ", "_").Replace(redactCredentials(t.q.name))
	path := dir + "/" + t.today() + "-" + name + "-" + notInAFileName.ReplaceAllString(redactCredentials(t.version), "-") + ".json"
	return path, os.WriteFile(path, data, 0o600)
}

// log appends one event to the auditor's log. A log that cannot be written
// changes nothing.
func (a *Auditor) log(event any) {
	line, err := jsonLine(event)
	if err != nil || os.MkdirAll(a.dataDir(), 0o755) != nil {
		return
	}
	file, err := os.OpenFile(a.dataDir()+"/audit-log.jsonl", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer file.Close()
	file.Write(line) //nolint:errcheck
}

// jsonLine is a value as one line of JSON.
func jsonLine(value any) ([]byte, error) {
	var out strings.Builder
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	err := encoder.Encode(value)
	return []byte(out.String()), err
}

func (t *audit) logAudit() {
	type fields = map[string]any
	t.log(fields{
		"ts": t.stamp(), "event": "package_audit", "safe_version": t.host.Version,
		"spec": redactCredentials(t.q.spec), "op": t.q.op, "ecosystem": t.q.ecosystem, "installer": t.q.selection.installer, "gate": t.q.gate, "verdict": t.Verdict,
		"resolution": fields{"status": t.resolutionStatus(), "method": t.resolved.method, "primary": redactCredentials(t.version), "versions": some(t.resolved.versions)},
		"release": fields{
			"version": given(t.ages.youngest), "primary_age_days": t.primaryAge(), "cooldown_days": t.cooldown, "waived": t.ReleaseExempt,
		},
		"socket": fields{
			"status": t.socket.Status, "reason": t.socket.Reason, "class": t.socket.class(), "cached": t.socket.Cached, "note": t.socket.Note,
		},
		"socket_consent": fields{"required": t.SocketConsent.Required, "window_days": t.install().window},
		"warn_causes":    some(t.Causes),
	})
}

// print writes the report for a person.
func (t *audit) print() {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", laneredact.Args(args)...) }
	line("[safe audit] checking %s (%s)\n", audittool.Clean(redactCredentials(t.q.spec)), audittool.Clean(t.q.ecosystem))
	if t.resolved.ok {
		how := t.resolved.method
		if t.resolved.source != "" {
			how += " via " + t.resolved.source
		}
		if t.resolved.asked != "" {
			how += "; range " + t.resolved.asked
		}
		line("Resolved:    %s (%s)", strings.Join(t.resolved.versions, ", "), audittool.Clean(how))
	} else {
		line("Resolved:    (unresolved — auditing at package level)")
	}
	line("Socket:      %s", t.Lines.Socket)
	line("OSV:         %s", t.Lines.OSV)
	if t.Lines.Release != "" {
		line("Release age: %s", t.Lines.Release)
	}
	line("Blocklist:   %s", t.Lines.Block)
	if where := t.q.selection.npmProblem; where != "" {
		line("\n[safe audit] could not read or parse %s. The package registry is unknown", where)
	} else if t.custom {
		line("\n[safe audit] custom source: %s — advisory evidence covers the public registry identity only",
			audittool.Clean(strings.Join(t.q.sources, " ")))
	}
	switch {
	case t.socket.Status == "out_of_scope", t.socket.Status == "consent_required":
		line("\n[safe audit] %s", t.socket.Note)
	case t.socket.Status != "skipped" && !t.socket.Available:
		line("\n[safe audit] WARNING: socket CLI not available, skipping behavioral analysis\n[safe audit] Install: safe audit setup local")
	}
	line("\nVERDICT: %s", t.Verdict)
	t.host.Stdout.WriteString(b.String()) //nolint:errcheck
}

// Package is the "package-audit" command for one package.
func (a *Auditor) audit(q *question) int {
	if code, private := a.privateLane(q); private {
		return code
	}
	t, err := a.examine(q)
	if err != nil {
		return a.host.Refuse(exitInfrastructure, "safe audit: %v", err)
	}
	document := t.document()
	data, err := jsonfile.Encode(document)
	if err != nil {
		return a.host.Refuse(exitInfrastructure, "safe audit: the result cannot be written as JSON (%v) — audit-infrastructure breakage, not a package finding", err)
	}
	evidence, err := t.keep(data)
	if err != nil {
		return a.host.Refuse(exitInfrastructure, "safe audit: the result document cannot be kept (%v) — audit-infrastructure breakage, not a package finding; check %s", err, a.dataDir())
	}
	t.logAudit()
	if q.json {
		a.host.Stdout.Write(data) //nolint:errcheck
	} else {
		t.print()
		if !q.gate && t.Verdict != verdict.GO {
			t.hints(t.version, t.fixes)
			if t.Verdict == verdict.BLOCK {
				t.reviewHint()
			}
		}
	}
	if q.gate {
		code, err := t.gate(evidence)
		if err != nil {
			return audittool.Fail(a.host, "%v — audit-infrastructure breakage, not a package finding", err)
		}
		document.GateExit = &code
		a.giveResult(document)
		return code
	}
	switch t.Verdict {
	case verdict.GO:
		return exitGO
	case verdict.WARN:
		return exitWarn
	}
	return exitBlock
}

// giveResult writes the document the gate asked for. The gate must never read
// an older one as this answer.
func (a *Auditor) giveResult(result any) {
	path := a.lead.ResultOut
	if path == "" {
		return
	}
	data, err := jsonfile.Encode(result)
	if err == nil {
		err = os.WriteFile(path, data, 0o600)
	}
	if err != nil {
		os.Remove(path)
	}
}
