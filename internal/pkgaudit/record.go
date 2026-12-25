package pkgaudit

import (
	"cmp"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/auditcli"
	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/strictjson"
)

const closureOverride = "CLOSURE_TTY_OVERRIDE"

// recordable are the answers a gate can record, with the exit status of the
// audit each of them answers. A clean check is not one: only the audit itself
// writes that evidence.
var recordable = map[string]int{
	"WARN_TTY_OVERRIDE": exitWarn, closureOverride: exitWarn, "INFRA_TTY_OVERRIDE": exitInfra,
	"SOCKET_RATE_LIMIT_COMMAND_OVERRIDE": exitRateLimit, "GO_SOCKET_DECLINED": exitConsent, "GO_SOCKET_CONFIRMED": exitConsent,
	"GO_PENDING_CONFIRMED": exitPending, "TOLERATED_WARN_TTY_OVERRIDE": exitTolerated, "RECORDED_BLOCK_OVERRIDE_TTY": exitBlockCovered,
	"BLOCK_TTY_OVERRIDE": exitBlock,
}

// Record is the "record-installed" command. An install gate calls it once the
// operator said yes, with the result document of the audit they answered: the
// document names the artifact, never the caller.
func (a *Auditor) Record(args []string) int {
	if !a.host.OperatorTerminal() {
		return a.host.Refuse(host.Operator, "safe audit: BLOCKED record-installed — reusable consent requires the operator terminal; agents must ask the operator to accept the exact artifact; details: safe explain")
	}
	fail := func(format string, args ...any) int {
		return audittool.Fail(a.host, "record-installed: "+format, args...)
	}
	values, _, err := auditcli.BindPairs("record-installed", args)
	if err != nil {
		return audittool.Fail(a.host, "%v", err)
	}
	raw, err := os.ReadFile(values["--result"])
	if err != nil {
		return fail("cannot read result document")
	}
	if err := strictjson.ExactDocument(raw); err != nil {
		return fail("cannot read result document")
	}
	result, err := decode(raw)
	if err != nil {
		return fail("cannot read result document")
	}
	decision, source := values["--verdict"], values["--source-id"]
	status, known := recordable[decision]
	block := member(result, "block")
	switch {
	case !known:
		return fail("verdict not recordable here: %s", cmp.Or(decision, "<empty>"))
	case decision == "BLOCK_TTY_OVERRIDE" && text(member(block, "class")) != "advisory":
		return fail("malware or non-advisory BLOCK is not reusable")
	case source != implicitDefault && !strings.HasPrefix(source, "explicit:"):
		return fail("invalid source identity")
	case member(result, "gate_exit") != any(json.Number(strconv.Itoa(status))):
		return fail("result gate_exit does not match verdict %s", decision)
	}
	versions := union(words(member(result, "resolved_versions")), nil)
	id := artifact{text(member(result, "ecosystem")), text(member(result, "package")), "", source}
	switch {
	case len(versions) != 1 || versions[0] == "":
		return fail("result names no single resolved version")
	case id.ecosystem == "" || id.name == "":
		return fail("result has no ecosystem or no package")
	}
	id.version = versions[0]
	if decision == closureOverride {
		return a.recordClosure(id, member(result, "closure"))
	}

	given := answer{decision: decision}
	if overrides(decision) && text(member(block, "class")) == "advisory" {
		given.advisories = words(member(block, "advisories"))
	}
	if object, _ := result.(map[string]any); object["approval_scope"] != nil {
		if object["approval_scope"] != "closure" {
			return fail("invalid approval scope")
		}
		given.closure = true
		if decision == "TOLERATED_WARN_TTY_OVERRIDE" {
			wait, isBool := member(object["closure"], "wait").(bool)
			ids, err := texts(member(object["closure"], "advisories"))
			if err != nil || !isBool || !wait && len(ids) == 0 {
				return fail("missing dependency answer")
			}
			given.waited = &closureAnswer{advisories: ids, wait: wait}
		}
	}
	// These three are also the receipt of the package, as they always were. A
	// signed statement of an earlier release is made of the receipts.
	if slices.Contains([]string{"WARN_TTY_OVERRIDE", "GO_SOCKET_DECLINED", "GO_PENDING_CONFIRMED"}, decision) {
		reasons := append([]string{strings.ToLower(decision)}, words(member(result, "warn_causes"))...)
		if err := a.writeReceipt(id, decision, reasons, ""); err != nil {
			return fail("%v", err)
		}
	}
	if err := a.approve(id, given); err != nil {
		return fail("%v", err)
	}
	a.host.Errorf("[safe audit] recorded gate-confirmed install: %s@%s (%s)", id.key(), id.version, decision)
	return exitGO
}

// recordClosure keeps the operator's answer about a dependency that a project
// command brings in: for these advisories, or for the wait after a release.
func (a *Auditor) recordClosure(id artifact, value any) int {
	fail := func(format string, args ...any) int {
		return audittool.Fail(a.host, "record-installed: "+format, args...)
	}
	given, valid := readClosureAnswer(value)
	switch {
	case id.source != implicitDefault:
		return fail("closure confirmations apply only to implicit-default")
	case grantEcosystem(id.ecosystem) != "npm":
		return fail("closure confirmations support npm only")
	case !projectlane.ValidClosureName(id.name) || !projectlane.ExactClosureVersion(id.version):
		return fail("closure package name or version is malformed")
	case !valid:
		return fail("result carries no valid closure confirmation")
	}
	replaced, err := a.confirmClosure(id.name, id.version, given)
	if err != nil {
		return fail("%v", err)
	}
	if replaced {
		a.host.Errorf("[safe audit] an earlier closure confirmation entry for npm:%s@%s was not what record-installed writes and was replaced by this answer alone", id.name, id.version)
	}
	what := strings.Join(given.advisories, ", ")
	switch {
	case given.wait && what != "":
		what += "; wait"
	case given.wait:
		what = "wait"
	}
	a.host.Errorf("[safe audit] recorded closure confirmation: npm:%s@%s (%s)", id.name, id.version, what)
	return exitGO
}

// Approvals is the "approvals" command: what the operator accepted on this
// machine, and how they take it back.
func (a *Auditor) Approvals(args []string) int {
	const usage = "usage: safe audit approvals [remove <ecosystem>:<package>@<version> [--source <source>]]"
	store, err := a.readStore(installStore)
	if err != nil {
		return audittool.Fail(a.host, "%v", err)
	}
	all := listApprovals(store)
	if len(args) == 0 {
		for _, one := range all {
			a.host.Stdout.WriteString(one.line() + "\n") //nolint:errcheck
		}
		if len(all) == 0 {
			a.host.Errorf("[safe audit] no install was approved on this machine")
		}
		return exitGO
	}
	id := artifact{source: implicitDefault}
	switch {
	case args[0] == "remove" && len(args) == 4 && args[2] == "--source":
		id.source = args[3]
	case args[0] != "remove" || len(args) != 2:
		return audittool.Fail(a.host, usage)
	}
	ecosystem, spec, _ := strings.Cut(args[1], ":")
	id.ecosystem = ecosystemName(ecosystem)
	if at := strings.LastIndexByte(spec, '@'); at > 0 {
		id.name, id.version = spec[:at], spec[at+1:]
	}
	if id.name == "" || id.version == "" {
		return audittool.Fail(a.host, usage)
	}
	if !a.host.OperatorTerminal() {
		return a.host.Refuse(host.Operator, "safe audit: BLOCKED approvals remove — only the operator takes back their own approval, at their terminal: safe audit approvals %s", strings.Join(args, " "))
	}
	removed, err := a.withdraw(id)
	if err != nil {
		return audittool.Fail(a.host, "%v", err)
	}
	if removed == 0 {
		audittool.Errorf(a.host, "no approval of %s@%s from %s", id.key(), id.version, id.source)
		for _, one := range all {
			if one.key() == id.key() {
				a.host.Errorf("  %s", one.line())
			}
		}
		return 1
	}
	a.log(map[string]any{
		"ts": a.stamp(), "event": "approval_withdrawn", "safe_version": a.host.Version,
		"ecosystem": id.ecosystem, "package": id.name, "version": id.version, "source": id.source,
	})
	a.host.Errorf("[safe audit] withdrew the approval of %s@%s; the next install is judged again", id.key(), id.version)
	if _, pinned := a.hostGrant(id.ecosystem, id.name, id.version); pinned {
		a.host.Errorf("[safe audit] a host-allow entry still allows it: safe run host-allow remove %s", id.name)
	}
	a.host.Errorf("[safe audit] a machine that follows this one keeps its allowance until it reads your next signed statement (safe run host-allow export)")
	return exitGO
}

func (one installApproval) line() string {
	line := one.key() + "@" + one.version
	if one.Closure {
		line += " (as a dependency)"
	}
	if one.Decision != "" {
		line += " " + one.Decision
	}
	if one.source != implicitDefault {
		line += " --source " + one.source
	}
	return laneredact.Text(redactCredentials(line))
}
