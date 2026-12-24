package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/projectlane"
)

// ScanProject scans the project the command works on and returns 0 to go on.
// Only the critical findings of the ecosystem the tool installs, and those
// that name none, stop the command. requirements are the requirement files the
// command names: they are scanned whatever they are called.
//
// The decision comes from the result document and never from the exit status:
// a scan that finds a critical advisory succeeds.
func (g *Gate) ScanProject(requirements ...string) int {
	return g.scanProject(false, requirements...)
}

// scanProject is ScanProject. resident says that the command fetches nothing:
// the scan is then a report, and only a malware record or a scan without a
// result stops the command.
func (g *Gate) scanProject(resident bool, requirements ...string) int {
	if missing, code := g.AuditorMissing(); missing {
		return code
	}
	args := []string{"repo-audit", or(g.Selectors.ProjectDir, "."), "--deps-only", "--allow-missing-tools"}
	for _, file := range requirements {
		args = append(args, "--pip-requirement", file)
	}
	report, err := g.scanResult()
	if err != nil {
		// Without a document there is no verdict to read. The operator still
		// gets the report; with nobody to read it the scan is not run.
		if g.Host.OperatorTerminal() {
			cmd := g.Auditor(context.Background(), args...)
			cmd.Stdout, cmd.Stderr = g.Host.Stdout, g.Host.Stdout
			cmd.Run()
		}
		return g.NoVerdict("cannot allocate a scan result file (%v)", err)
	}
	defer os.Remove(report)

	var said bytes.Buffer
	cmd := g.Auditor(context.Background(), append(args, "--result-out", report)...)
	cmd.Stdin = g.Host.Stdin
	out := io.Writer(&said)
	cmd.Stdout, cmd.Stderr = out, out
	status := host.ExitCode(cmd.Run())
	if text := strings.TrimRight(said.String(), "\n"); text != "" {
		io.WriteString(g.Host.Stdout, text+"\n")
		// The question below is about this report.
		if !host.IsTerminal(g.Host.Stdout) && g.Host.OperatorTerminal() {
			g.Host.Printf("%s\n", text)
		}
	}

	scan, err := readScan(report)
	if err == nil && resident && !holdsMalware(report) {
		found := ""
		if _, critical, _, _ := scan.Preflight(g.Tool); critical > 0 {
			found = fmt.Sprintf(" Its %d critical finding(s) do not gate the command.", critical)
		}
		g.errorf("safe install: this %s %s installs nothing, every module of the project is already on this machine: the project scan is a report.%s", g.Tool, g.Subcommand, found)
		return 0
	}
	if err == nil {
		scope, critical, others, coverage := scan.Preflight(g.Tool)
		if rest := scan.Total - critical; rest > 0 {
			g.errorf("safe install: %d critical finding(s) in this project's %s dependencies do not gate this %s install (it changes only %s dependencies); review them: safe audit repo-audit .",
				rest, strings.Join(others, ", "), g.Tool, scope)
		}
		if critical > 0 {
			if scope != "" {
				scope += " "
			}
			return g.confirmCritical("safe audit repo-audit reported %d critical finding(s) in this project's %sdependencies", critical, scope)
		}
		if status == 0 {
			// A scanner that broke, or covered only a part, does not stop an
			// install, and what was not checked is said.
			if coverage != "" {
				g.errorf("safe install: %s — safe doctor", coverage)
			}
			return 0
		}
	} else if status == 0 {
		return g.NoVerdict("safe audit repo-audit produced no readable result")
	}
	// The scan failed. "critical" in what it said before it did is the best
	// evidence there is.
	if strings.Contains(strings.ToLower(said.String()), "critical") {
		return g.confirmCritical("safe audit repo-audit failed with exit %d after reporting critical findings", status)
	}
	return g.NoVerdict("safe audit repo-audit failed with exit %d", status)
}

// NoVerdict is the end of a project scan that says nothing: a breakage to
// fix, never a clean project and never a finding. The operator reads the
// warning and the install goes on; a session without one stops.
func (g *Gate) NoVerdict(format string, args ...any) int {
	what := fmt.Sprintf(format, args...)
	if g.Host.OperatorTerminal() {
		g.Host.Printf("safe install: %s; the project was NOT audit-gated — safe doctor; proceeding\n", what)
		return 0
	}
	return g.refuse(host.Policy, "safe: BLOCKED install — %s (audit-infrastructure breakage, not a package finding); the project was NOT audit-gated; fix the scanner and retry — safe doctor; details: safe explain", what)
}

func (g *Gate) confirmCritical(format string, args ...any) int {
	if !g.Host.OperatorTerminal() {
		return g.refuse(host.Operator, "safe: BLOCKED install — safe audit repo-audit found critical findings and this shell is non-interactive; to allow: ask the operator to re-run interactively and review; details: safe explain")
	}
	g.Host.Printf("safe install: "+format+"\n", args...)
	switch g.Ask("safe install: proceed despite the critical findings (full report: safe audit repo-audit .)? [y/N] ") {
	case Yes:
		return 0
	case Unanswered:
		return g.refuse(host.Operator, "safe: BLOCKED install — the project has critical findings and safe could not confirm the operator's answer; run the command again and answer at an interactive terminal; details: safe explain")
	}
	return g.refuse(host.Policy, "safe: BLOCKED install — the project has critical findings and you declined to proceed; details: safe explain")
}

// scanResult allocates the private file of the scan's document. A full or
// unwritable scratch directory must not weaken the gate, so the data directory
// is tried next.
func (g *Gate) scanResult() (string, error) {
	file, err := g.Host.CreateTemp("gate-scan-")
	if err != nil {
		dir := g.Host.Roots.Data + "/gate"
		os.MkdirAll(dir, 0o700)
		if file, err = os.CreateTemp(dir, "scan-"); err != nil {
			return "", err
		}
	}
	defer file.Close()
	return file.Name(), nil
}

// holdsMalware reports whether the scan found a malware record of the advisory
// database.
func holdsMalware(path string) bool {
	raw, err := jsonfile.ReadRegular(path)
	if err != nil {
		return false
	}
	var document any
	json.Unmarshal(raw, &document)
	findings, _ := Member(document, "cve_scan", "findings").([]any)
	return slices.ContainsFunc(findings, func(finding any) bool { return strings.HasPrefix(Text(Member(finding, "id")), "MAL-") })
}

func readScan(path string) (projectlane.InstallScan, error) {
	raw, err := jsonfile.ReadRegular(path)
	if err != nil {
		return projectlane.InstallScan{}, err
	}
	return projectlane.ReadInstallScan(bytes.NewReader(raw), false)
}
