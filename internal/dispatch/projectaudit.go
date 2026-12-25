package dispatch

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/projectlane"
)

// manifests are the files that make a directory a project worth an audit, in
// the order they are shown.
var manifests = []string{"package.json", "requirements.txt", "pyproject.toml", "Cargo.toml", "composer.json", "go.mod"}

func manifestsHere() (found []string) {
	for _, name := range manifests {
		if info, err := os.Stat(name); err == nil && info.Mode().IsRegular() {
			found = append(found, name)
		}
	}
	return found
}

// auditProject audits what the project in the current directory depends on. It
// starts no package manager: the operator's yes says that they read the
// findings, and installs nothing.
func auditProject(g *gate.Gate, yes bool) int {
	h := g.Host
	h.MirrorStderr()
	defer h.FinishMirror()
	dir, err := os.Getwd()
	if err != nil {
		return fail(h, "the current directory cannot be read: %v", err)
	}
	found := manifestsHere()
	if len(found) == 0 {
		return fail(h, "safe install --project found no manifest in %s (looked for: %s)", printable(dir), strings.Join(manifests, " "))
	}
	// Every end of the audit is in the log, and a refusal names the way out.
	refuse := func(code int, decision, extra, why, remedy string) int {
		g.Log("project", dir, decision, extra)
		return h.Refuse(code, "safe: BLOCKED project audit — %s; to allow: %s; details: safe explain", why, remedy)
	}
	if !host.Executable(h.Dir + "/safe-audit") {
		return refuse(host.Policy, "REFUSED_AUDIT_MISSING", "", "safe audit is not executable at "+h.Dir+"/safe-audit, so nothing was checked", "repair the install — safe doctor")
	}

	log, err := scanLog(h)
	if err != nil {
		return refuse(host.Policy, "REFUSED_SCAN_UNREADABLE", "", "the log of the scan cannot be written ("+printable(err.Error())+"), so nothing was checked", "free or repair that directory")
	}
	defer log.Close()
	fix := "fix the scanner — safe doctor, output in " + log.Name()
	// A document of its own: the published one of the day is shared, and a scan
	// of another project can replace it before it is read.
	result, err := h.CreateTemp("project-scan-")
	if err != nil {
		return refuse(host.Policy, "REFUSED_SCAN_UNREADABLE", "", "the result of the scan cannot be written ("+printable(err.Error())+"), so nothing was checked", "free or repair that directory")
	}
	result.Close()
	defer os.Remove(result.Name())

	// A tool that is not installed is a line of the report. It does not keep the
	// project from being audited.
	cmd := g.Auditor(context.Background(), "repo-audit", ".", "--deps-only", "--allow-missing-tools", "--result-out", result.Name())
	cmd.Stdin, cmd.Stdout, cmd.Stderr = h.Stdin, log, log
	status := host.ExitCode(cmd.Run())
	raw, _ := jsonfile.ReadRegular(result.Name()) // an unreadable one is an empty one
	if status != 0 || len(raw) == 0 {
		why := "safe audit repo-audit reported success but produced no result document"
		switch {
		case status != 0 && len(raw) > 0:
			why = fmt.Sprintf("safe audit repo-audit exited %d after writing its result", status)
		case status != 0:
			why = fmt.Sprintf("safe audit repo-audit failed (exit %d) and produced no result", status)
		}
		return refuse(host.Policy, "REFUSED_SCAN_UNREADABLE", fmt.Sprintf("exit=%d", status), why+", so nothing was checked", fix)
	}
	var audit projectlane.ProjectAudit
	scan, err := projectlane.ReadInstallScan(bytes.NewReader(raw), true)
	if err == nil {
		audit, err = scan.Audit()
	}
	if err != nil {
		return refuse(host.Policy, "REFUSED_SCAN_UNPARSEABLE", "verdict=UNKNOWN", "the safe audit result is not readable as a verdict, so nothing was checked", fix)
	}
	if broken := strings.Join(audit.Broken, ", "); broken != "" {
		return refuse(host.Policy, "REFUSED_SCANNER_BROKEN", "tools="+broken, "scanner failure ("+broken+"); the project was not fully checked", fix)
	}

	fmt.Fprintf(h.Stdout, "safe install: project audit — %s\n  manifests: %s\n%s\n", printable(dir), strings.Join(found, " "), audit.Summary)
	said, _ := os.ReadFile(log.Name()) // for display only
	if note := lastLine(said, "[safe audit] scan cache hit"); note != "" {
		fmt.Fprintf(h.Stdout, "  scan cache hit%s\n", note)
	}
	for line := range strings.Lines(string(said)) {
		if strings.HasPrefix(line, "Not scanned: ") {
			fmt.Fprintf(h.Stdout, "  %s\n", printable(strings.TrimSpace(line)))
		}
	}
	if audit.Findings != "" {
		fmt.Fprintln(h.Stdout, audit.Findings)
	}
	if published := lastLine(said, "Details: "); published != "" {
		fmt.Fprintf(h.Stdout, "  details:   %s\n", published)
	}
	fmt.Fprintf(h.Stdout, "  scan log:  %s\n", log.Name())

	verdict := "verdict=" + audit.Verdict
	switch {
	case audit.Critical > 0 || audit.Verdict == "BLOCK":
		// --yes accepts a warning, never this.
		sources := strings.Join(audit.Sources, ", ")
		if sources == "" {
			sources = "verdict " + audit.Verdict
		}
		return refuse(host.Blocked, "REFUSED_BLOCK", fmt.Sprintf("critical=%d %s", audit.Critical, verdict), "critical advisories in this project's dependencies ("+sources+")", "operator review — safe audit repo-audit .")
	case audit.Verdict == "GO" && (yes || !h.OperatorTerminal()):
		g.Log("project", dir, "PROCEED", verdict)
		return 0
	case yes:
		g.Log("project", dir, "ACCEPTED_WARN", verdict)
		return 0
	case !h.OperatorTerminal():
		return refuse(host.Operator, "REFUSED_WARN", verdict, "verdict "+audit.Verdict+" needs operator review and this shell is non-interactive", "ask the operator to re-run it interactively, or re-run with --yes after review")
	}
	accepted := "ACCEPTED_WARN"
	if audit.Verdict == "GO" {
		accepted = "PROCEED"
	}
	if g.Ask("safe: accept these audit results for this project? [y/N] ") != gate.Yes {
		g.Log("project", dir, "DECLINED", verdict)
		return fail(h, "project audit not accepted")
	}
	g.Log("project", dir, accepted, verdict)
	return 0
}

// scanLog is where the output of a scan is kept. A refusal names it: a broken
// scanner can print hundreds of lines, and a refusal is one.
func scanLog(h *host.Host) (*os.File, error) {
	dir := h.Roots.Data + "/install/project-scans"
	if os.MkdirAll(dir, 0o755) == nil {
		file, err := os.Create(fmt.Sprintf("%s/%s-%d.log", dir, time.Now().Format("20060102T150405"), os.Getpid()))
		if err == nil {
			return file, nil
		}
	}
	return h.CreateTemp("project-scan-log-")
}

// lastLine is what follows this start in the last line that has it.
func lastLine(text []byte, start string) (rest string) {
	for line := range strings.Lines(string(text)) {
		if after, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), start); ok {
			rest = printable(after)
		}
	}
	return rest
}
