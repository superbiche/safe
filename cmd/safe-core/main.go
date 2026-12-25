// safe-core contains small, stdlib-only pieces of safe's strangler migration.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/auditremote"
	"github.com/superbiche/safe/internal/dispatch"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/lockdiff"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/setup"
	"github.com/superbiche/safe/internal/strictjson"
	"github.com/superbiche/safe/internal/treescan"
	"github.com/superbiche/safe/internal/verdict"
)

var version = "dev"

func main() {
	if len(os.Args) == 2 && os.Args[1] == host.MirrorCommand {
		os.Exit(host.Mirror())
	}
	if len(os.Args) > 1 && os.Args[1] == lane.ScanCommand {
		os.Exit(runProgram("safe", func(h *host.Host, _ string, args []string) int { return lane.ScanProject(h, args[1:]) }, os.Args))
	}
	if name, start := programFor(os.Args); start != nil {
		os.Exit(runProgram(name, start, os.Args))
	}
	// If Bash exits before reading an allocation, let Scratch handle EPIPE
	// and run its cleanup instead of dying on a write to stdout.
	if len(os.Args) >= 3 && os.Args[1] == "audit-files" && os.Args[2] == "scratch" {
		signal.Ignore(syscall.SIGPIPE)
	}
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "--version" {
		fmt.Fprintln(stdout, version)
		return 0
	}
	if len(args) > 0 && (args[0] == "run-install" || args[0] == "run-package") {
		return runContainer(args[0], args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "run-notice" {
		return runNotice(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "run-refuse" {
		return runRefuse(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "run-launch" {
		return runLaunch(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "run-link" {
		return runLink(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "run-present" {
		return runPresent(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "run-report" {
		return runReport(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "run" {
		return nativeRunWithTimeout(args[1:], stdin, stdout, stderr, 90*time.Second)
	}
	if len(args) > 0 && args[0] == "run-transfer" {
		return runTransfer(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "install-sync" {
		return installSync(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "run-refresh" {
		return runRefresh(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "run-change" {
		return runChange(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "report-fp" {
		return runProgram("safe", func(h *host.Host, _ string, args []string) int { return dispatch.ReportFP(h, args) }, args)
	}
	if len(args) > 0 && args[0] == "self-install" {
		return setup.Install(release(), args[1:])
	}
	if len(args) > 0 && args[0] == "self-uninstall" {
		return setup.Uninstall(release(), args[1:])
	}
	if len(args) > 0 && args[0] == "explain" {
		return explain(args[1:], stdin, stdout)
	}
	if len(args) > 0 && args[0] == "dispatch" {
		return dispatchCommand(args[1:], stdin, stdout)
	}
	if len(args) > 0 && args[0] == "gate-confirm" {
		return gateConfirm(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "gate-targets" {
		return gateTargets(args[1:], stdin, stdout)
	}
	if len(args) > 0 && args[0] == "npm-reading" {
		return npmReading(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "roots" {
		return rootsCommand(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "package-verdict" {
		return packageVerdict(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "reify-candidates" {
		return reifyCandidates(args[1:], stdout, stderr)
	}
	if len(args) == 1 && args[0] == auditremote.AgentCommand {
		return treescan.Agent(version)
	}
	if len(args) > 0 && args[0] == "tools-scan" {
		return toolsScan(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "node-tree" {
		return nodeTree(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "repeated-members" {
		return repeatedMembers(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "one-shot-store" {
		return oneShotStore(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-graph" {
		return projectGraph(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-diff" {
		return projectDiff(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-decide" {
		return projectDecide(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-bundles" {
		return projectBundles(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-releases" {
		return projectReleases(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-advisory-get" {
		return projectAdvisoryGet(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-advisory-put" {
		return projectAdvisoryPut(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-advisory-check" {
		return projectAdvisoryCheck(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-roots" {
		return projectRoots(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "env-exec" {
		return envExec(args[1:], stderr)
	}
	if len(args) > 0 && args[0] == "project-bind" {
		return projectBind(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-lockfile-admit" {
		return projectLockfileAdmit(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "exact-versions" {
		return exactVersions(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "git-tree-entry" {
		return gitTreeEntry(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 {
		switch args[0] {
		case "audit-normalize", "audit-rows", "audit-workspaces":
			return ecosystemAudit(args, stdin, stdout)
		}
	}
	if len(args) > 0 && args[0] == "scan-discover" {
		return scanDiscover(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "scan-inputs" {
		return scanInputs(args[1:], stdin, stdout)
	}
	if len(args) > 0 {
		switch args[0] {
		case "release-state":
			return releaseState(args[1:], stdin, stdout)
		case "release-tag":
			return releaseTag(args[1:], stdin, stdout)
		case "gpg-status":
			return gpgStatus(args[1:], stdin, stdout)
		case "run-history":
			return runHistory(args[1:], stdin, stdout)
		case "run-config-check":
			return 2 // Retired settings and limits. Leave the input and both outputs untouched.
		case "run-link-check":
			return checkRunLink(args[1:], stdin, stdout)
		case "run-link-aliases":
			return runLinkAliases(args[1:], stdout, stderr)
		case "run-link-plan":
			return runLinkPlan(args[1:], stdin, stdout, stderr)
		case "run-change-check":
			return checkRunChange(args[1:], stdin, stdout)
		case "run-transfer-check":
			return checkRunTransfer(args[1:], stdin, stdout)
		case "run-config":
			return runConfig(args[1:], stdin, stdout)
		case "run-dispatch":
			return runDispatch(args[1:], stdin, stdout)
		case "audit-dispatch":
			return auditDispatch(args[1:], stdin, stdout)
		case "audit-stores":
			return auditStores(args[1:], stdout)
		case "audit-lane-request":
			return auditLaneRequest(args[1:], stdin, stdout)
		case "audit-command":
			return auditCommand(args[1:], stdin, stdout)
		case "audit-files":
			return auditFiles(args[1:], stdin, stdout)
		case "audit-history":
			return auditHistory(args[1:], stdout)
		case "audit-bundle":
			return auditBundle(args[1:], stdin, stdout, stderr)
		case "audit-machines":
			return auditMachines(args[1:], stdout)
		case "audit-missing":
			return auditMissing(args[1:], stdin, stdout)
		case "audit-strategy":
			return auditStrategy(args[1:], stdout)
		case "audit-project":
			return auditProject(args[1:], stdin, stdout)
		case "audit-tools":
			return auditTools(args[1:], stdin, stdout)
		}
	}
	if len(args) > 0 && args[0] == "audit-remote" {
		return auditRemote(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "scan-stage" {
		return scanStage(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "scan-cache" {
		return scanCache(args[1:], stdin, stdout)
	}
	if len(args) > 0 && args[0] == "scan-report" {
		return scanReport(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-scan-verdict" {
		return projectScanVerdict(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-scan-scope" {
		return projectScanScope(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-scan-coverage" {
		return projectScanCoverage(args[1:], stdout, stderr)
	}
	if len(args) > 0 && (args[0] == "project-scan-summary" || args[0] == "project-scan-incomplete") {
		return projectScanSummary(args, stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-report" {
		return projectReport(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "lane-redact" {
		return laneRedact(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-scripts" {
		return projectScripts(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-baseline" {
		return projectBaseline(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-admit" {
		return projectAdmit(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-workspaces" {
		return projectWorkspaces(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-filter-lockfile" {
		return projectFilterLockfile(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "project-tree" {
		return projectTree(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "private-trust" {
		return privateTrust(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "ci-delta" {
		return ciDelta(args[1:], stdout, stderr)
	}

	registryHosts, oldLockfile, newLockfile, ok := lockdiffArgs(args)
	if !ok {
		fmt.Fprintln(stderr, "safe-core: usage: safe-core lockdiff [--registry-host <host>]... <old-lockfile> <new-lockfile>")
		fmt.Fprintln(stderr, reifyCandidatesUsage)
		fmt.Fprintln(stderr, "safe-core: usage: safe-core package-verdict < evidence.json")
		fmt.Fprintln(stderr, toolsScanUsage)
		fmt.Fprintln(stderr, privateTrustUsage)
		fmt.Fprintln(stderr, nodeTreeUsage)
		fmt.Fprintln(stderr, projectGraphUsage)
		fmt.Fprintln(stderr, projectDiffUsage)
		fmt.Fprintln(stderr, projectDecideUsage)
		fmt.Fprintln(stderr, projectReleasesUsage)
		fmt.Fprintln(stderr, projectAdvisoryGetUsage)
		fmt.Fprintln(stderr, projectAdvisoryPutUsage)
		fmt.Fprintln(stderr, projectAdvisoryCheckUsage)
		fmt.Fprintln(stderr, projectRootsUsage)
		fmt.Fprintln(stderr, projectBindUsage)
		fmt.Fprintln(stderr, projectBaselineUsage)
		fmt.Fprintln(stderr, projectLockfileAdmitUsage)
		fmt.Fprintln(stderr, gitTreeEntryUsage)
		fmt.Fprintln(stderr, exactVersionsUsage)
		fmt.Fprintln(stderr, projectTreeUsage)
		fmt.Fprintln(stderr, projectScriptsUsage)
		fmt.Fprintln(stderr, projectScanSummaryUsage)
		fmt.Fprintln(stderr, projectReportUsage)
		fmt.Fprintln(stderr, ciDeltaUsage)
		return 2
	}

	oldPackages, err := lockdiff.LoadWithRegistryHosts(oldLockfile, registryHosts)
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: lockdiff: %v\n", err)
		return 3
	}
	newPackages, err := lockdiff.LoadWithRegistryHosts(newLockfile, registryHosts)
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: lockdiff: %v\n", err)
		return 3
	}

	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	diff := lockdiff.Compare(oldPackages, newPackages)
	projectlane.MarkUnaudited(&diff, oldPackages)
	if err := encoder.Encode(diff); err != nil {
		fmt.Fprintf(stderr, "safe-core: lockdiff: write JSON: %v\n", err)
		return 3
	}
	return 0
}

// packageVerdict decides a verdict from an evidence document on stdin.
//
// Malformed evidence is exit 3, never a verdict: a decision layer that cannot
// read its input has no evidence, and emitting any verdict there — including a
// warning one — would let a serialization bug masquerade as a real check.
func packageVerdict(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "safe-core: usage: safe-core package-verdict < evidence.json")
		return 2
	}

	raw, err := io.ReadAll(stdin)
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: package-verdict: read evidence: %v\n", err)
		return 3
	}
	// A repeated member is refused before anything reads the document: json keeps
	// the last occurrence silently, so two conflicting values for one fact would
	// resolve by byte order — a verdict decided by serialization, which this
	// decision layer must not admit even though its evidence is machine-assembled.
	if err := strictjson.RejectRepeatedMembers(raw); err != nil {
		fmt.Fprintf(stderr, "safe-core: package-verdict: read evidence: %v\n", err)
		return 3
	}
	// Shape first, then decode: the decoder cannot tell an absent adverse fact
	// from a benign zero, so the raw document is checked for every key the
	// decision reads before any of it is turned into typed values.
	if err := verdict.RequireShape(raw); err != nil {
		fmt.Fprintf(stderr, "safe-core: package-verdict: incomplete evidence: %v\n", err)
		return 3
	}

	var evidence verdict.Evidence
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&evidence); err != nil {
		fmt.Fprintf(stderr, "safe-core: package-verdict: read evidence: %v\n", err)
		return 3
	}
	if err := evidence.Validate(); err != nil {
		fmt.Fprintf(stderr, "safe-core: package-verdict: unusable evidence: %v\n", err)
		return 3
	}

	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(verdict.Decide(evidence)); err != nil {
		fmt.Fprintf(stderr, "safe-core: package-verdict: write JSON: %v\n", err)
		return 3
	}
	return 0
}

// reifyCandidates prints the lockfile artifacts a real install would still
// materialize into a project tree.
//
// A project directory that cannot be read is exit 3, never an empty candidate
// set: an unreadable tree is evidence about the tooling, not about the tree,
// and reporting "nothing to fetch" there would vouch for a projection nobody
// checked. An unreadable single entry inside a readable tree is different —
// that is a candidate, decided in ReifyCandidates.
func reifyCandidates(args []string, stdout, stderr io.Writer) int {
	registryHosts, platform, lockfile, projectDir, ok := reifyCandidatesArgs(args)
	if !ok {
		fmt.Fprintln(stderr, reifyCandidatesUsage)
		return 2
	}

	info, err := os.Stat(projectDir)
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: reify-candidates: read project directory: %v\n", err)
		return 3
	}
	if !info.IsDir() {
		fmt.Fprintf(stderr, "safe-core: reify-candidates: %q is not a directory\n", projectDir)
		return 3
	}

	entries, err := lockdiff.LoadEntries(lockfile, registryHosts)
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: reify-candidates: %v\n", err)
		return 3
	}

	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	candidates := lockdiff.ReifyCandidates(entries, projectDir, platform)
	projectlane.MarkUnauditedCandidates(&candidates)
	if err := encoder.Encode(candidates); err != nil {
		fmt.Fprintf(stderr, "safe-core: reify-candidates: write JSON: %v\n", err)
		return 3
	}
	return 0
}

func lockdiffArgs(args []string) (registryHosts []string, oldLockfile, newLockfile string, ok bool) {
	if len(args) == 0 || args[0] != "lockdiff" {
		return nil, "", "", false
	}

	lockfiles := make([]string, 0, 2)
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--registry-host":
			if i+1 >= len(args) || args[i+1] == "" {
				return nil, "", "", false
			}
			registryHosts = append(registryHosts, args[i+1])
			i++
		default:
			if len(lockfiles) == 2 || len(args[i]) > 1 && args[i][0] == '-' {
				return nil, "", "", false
			}
			lockfiles = append(lockfiles, args[i])
		}
	}
	if len(lockfiles) != 2 {
		return nil, "", "", false
	}
	return registryHosts, lockfiles[0], lockfiles[1], true
}

const reifyCandidatesUsage = "safe-core: usage: safe-core reify-candidates [--registry-host <host>]... [--os <platform>] [--cpu <arch>] <lockfile> <project-dir>"

// reifyCandidatesArgs parses the subcommand's argv exactly as lockdiffArgs
// parses its own: the same registry-host flag, the same refusal of an unknown
// option, and the same two-positional shape.
//
// --os/--cpu name the platform npm was told to resolve optional os/cpu
// constraints against, in npm's own spelling. Both accept npm's two argv
// forms and are last-wins, as npm's own config parsing is; an empty value is
// a usage error rather than a silent fall back to this machine, because a
// caller that means "this machine" passes no flag at all.
func reifyCandidatesArgs(args []string) (registryHosts []string, platform lockdiff.Platform, lockfile, projectDir string, ok bool) {
	fail := func() ([]string, lockdiff.Platform, string, string, bool) {
		return nil, lockdiff.Platform{}, "", "", false
	}

	positionals := make([]string, 0, 2)
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--registry-host":
			if i+1 >= len(args) || args[i+1] == "" {
				return fail()
			}
			registryHosts = append(registryHosts, args[i+1])
			i++
		case args[i] == "--os", strings.HasPrefix(args[i], "--os="):
			value, valued := flagValue(args, &i, "--os=")
			if !valued {
				return fail()
			}
			platform.OS = value
		case args[i] == "--cpu", strings.HasPrefix(args[i], "--cpu="):
			value, valued := flagValue(args, &i, "--cpu=")
			if !valued {
				return fail()
			}
			platform.CPU = value
		default:
			if len(positionals) == 2 || len(args[i]) > 1 && args[i][0] == '-' {
				return fail()
			}
			positionals = append(positionals, args[i])
		}
	}
	if len(positionals) != 2 || positionals[0] == "" || positionals[1] == "" {
		return fail()
	}
	return registryHosts, platform, positionals[0], positionals[1], true
}

// flagValue reads either argv form of a value-taking option — `--flag value`
// or `--flag=value` — advancing the cursor past a separate value.
func flagValue(args []string, i *int, prefix string) (string, bool) {
	if value, valued := strings.CutPrefix(args[*i], prefix); valued {
		return value, value != ""
	}
	if *i+1 >= len(args) || args[*i+1] == "" {
		return "", false
	}
	*i++
	return args[*i], true
}
