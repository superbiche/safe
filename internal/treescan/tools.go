package treescan

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/superbiche/safe/internal/auditmachine"
	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/discovery"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
)

// detect records where the scanners of a machine are.
func (r *run) detect(m auditmachine.Machine, refresh bool) error {
	unusable := fmt.Errorf("scanner cache unusable (%s) — audit-infrastructure breakage, not a package finding; repair or remove the file, then rerun", r.toolsFile())
	if !refresh {
		if cache, err := auditmachine.ReadCache(r.toolsFile()); err == nil && cache.Has(m.Name) {
			return nil
		}
	}
	entry := r.tools.Detect()
	if m.Kind == "ssh" {
		other, err := r.remote(m)
		if err != nil {
			return err
		}
		if entry, err = other.detect(); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	changed, err := auditmachine.Update(r.toolsFile(), m.Name, raw, m.Kind == "local")
	if err != nil {
		return unusable
	}
	if !changed {
		audittool.Verbosef(r.h, "%s: scanner cache already current; not rewriting %s", m.Name, r.toolsFile())
	}
	r.tools = audittool.New(r.h)
	return nil
}

// recorded is what detect wrote for a machine.
func (r *run) recorded(m auditmachine.Machine) (auditmachine.Entry, error) {
	cache, err := auditmachine.ReadCache(r.toolsFile())
	if err == nil {
		var entry auditmachine.Entry
		if entry, err = cache.Get(m.Name); err == nil {
			return entry, nil
		}
	}
	return nil, fmt.Errorf("scanner cache unusable (%s) — audit-infrastructure breakage, not a package finding; repair or remove the file, then rerun", r.toolsFile())
}

// coreTools asks whether to go on when the machine lacks one of the scanners
// every scan needs.
func (r *run) coreTools(m auditmachine.Machine, project string) error {
	entry, err := r.recorded(m)
	if err != nil {
		return err
	}
	check := auditmachine.ScanCheck{Machine: m.Name, Terminal: r.interactive()}
	return r.decide(check, project, entry.Missing(auditmachine.CoreTools()))
}

// projectTools does the same for the auditors of the ecosystems a tree has.
func (r *run) projectTools(j job, inv *discovery.Inventory, c *collector) error {
	var scanners []string
	for _, root := range inv.Roots {
		selected, err := discovery.SelectProject(root, len(c.pip) > 0)
		if err != nil {
			return fmt.Errorf("cannot determine required project tools: %v", err)
		}
		for _, s := range selected {
			if s.Ecosystem != "npm" || !inv.Outside(root) {
				scanners = append(scanners, s.Scanner)
			}
		}
	}
	check := auditmachine.ScanCheck{Machine: j.machine, ProjectTools: true, Terminal: r.interactive(), AllowMissing: j.options.AllowMissing, Copied: j.strategy != "local-direct"}
	return r.decide(check, j.target, r.tools.Missing(auditmachine.Requirements(scanners)))
}

// interactive reports whether a question can be asked: the operator is there
// and reads what this command prints.
func (r *run) interactive() bool { return r.h.OperatorTerminal() && host.IsTerminal(r.h.Stdout) }

func (r *run) decide(check auditmachine.ScanCheck, project string, absent []string) error {
	check.QuotedMachine = gate.ShellWord(check.Machine)
	if project != "" {
		check.QuotedProject = gate.ShellWord(project)
	}
	g := check.Guidance(absent)
	r.say(g)
	if g.Action == "ask" {
		r.h.Printf("%s", g.Prompt)
		answer, _ := r.h.Answer()
		g = auditmachine.ScanAnswer(check.Machine, answer)
		r.say(g)
	}
	if g.Action != "continue" {
		return skipped
	}
	return nil
}

func (r *run) say(g auditmachine.Guidance) {
	if g.Output != "" {
		fmt.Fprintln(r.h.Stdout, g.Output)
	}
	if g.Info != "" {
		audittool.Infof(r.h, "%s", g.Info)
	}
	for _, line := range g.Warnings {
		audittool.Warnf(r.h, "%s", line)
	}
}

// ToolsReport prints where each tool of safe is, and what is still looked up
// on the caller's PATH.
func ToolsReport(h *host.Host, args []string) int {
	return start(h, func(r *run) error {
		asJSON := len(args) == 1 && args[0] == "--json"
		if len(args) > 0 && !asJSON {
			return errors.New("usage: safe audit tools-report [--json]")
		}
		dir, err := os.Getwd()
		if err != nil {
			dir = h.Roots.Home
		}
		var answers []auditmachine.Delegate
		for _, tool := range r.tools.Tools {
			if tool.Class != "delegate" && tool.Class != "project" {
				continue
			}
			answer := auditmachine.Delegate{Name: tool.Name, Status: "0"}
			path, err := r.tools.Manager(r.ctx, tool.Name, dir)
			switch {
			case err == nil:
				answer.Path = path
			case errors.Is(err, audittool.ErrRelativeManager):
				answer.Status = "3"
			case errors.Is(err, audittool.ErrUnclassified):
				answer.Status = "4"
			default:
				answer.Status = "1"
			}
			answers = append(answers, answer)
		}
		report, err := r.tools.Report(answers)
		if err != nil {
			return fmt.Errorf("cannot read tool availability: %v", err)
		}
		report.Unrecorded = append(report.Unrecorded, r.tools.Unfound(r.ctx)...)
		if asJSON {
			return r.printJSON(report)
		}
		if err := report.Render(h.Stdout, audittool.ErrRelativeManager.Error(), audittool.RelativeManagerHint, audittool.ErrUnclassified.Error()); err != nil {
			return fmt.Errorf("cannot print tool availability: %v", err)
		}
		return nil
	})
}

func (r *run) printJSON(doc any) error {
	encoder := json.NewEncoder(r.h.Stdout)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	return encoder.Encode(doc)
}

// ToolsScanArgs are the arguments that tell tools-scan where its programs are.
// mise is the operator's, found like a scanner: one that a project puts first
// on the caller's PATH could answer that nothing is installed.
func ToolsScanArgs(h *host.Host) []string {
	tools := audittool.New(h)
	return []string{
		"--cache-dir", h.Roots.Data + "/audit/tools-scan/sbom",
		"--mise", tools.ManagementMise(), "--syft", tools.Resolve("syft"), "--grype", tools.Resolve("grype"),
		"--tool-path", strings.Join(tools.Dirs, ":") + ":" + tools.System,
	}
}

// The lockfile formats the reports count on osv-scanner to read.
var osvFormats = []string{
	"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "uv.lock", "poetry.lock",
	"Pipfile.lock", "composer.lock", "Cargo.lock", "go.mod", "pom.xml", "gradle.lockfile",
}

type lockfileSupport struct {
	Scanner     *string  `json:"scanner"`
	Version     *string  `json:"version"`
	OK          bool     `json:"ok"`
	Formats     []string `json:"formats"`
	Unsupported []string `json:"unsupported"`
	Unknown     []string `json:"unknown"`
	Note        *string  `json:"note"`
}

// LockfileSupport reports which formats the installed osv-scanner reads.
func LockfileSupport(h *host.Host, args []string) int {
	return start(h, func(r *run) error {
		for _, flag := range args {
			if flag != "--json" {
				return fmt.Errorf("unknown lockfile-support flag: %s", flag)
			}
		}
		support, err := r.lockfileSupport()
		if err != nil {
			return err
		}
		if len(args) > 0 {
			return r.printJSON(support)
		}
		fmt.Fprintf(h.Stdout, "osv-scanner: %s\nversion: %s\n", or(support.Scanner, "unavailable"), or(support.Version, "unknown"))
		if support.OK {
			fmt.Fprintf(h.Stdout, "all %d lockfile formats readable\n", len(support.Formats))
			return nil
		}
		for _, line := range [][2]string{
			{"UNREADABLE", strings.Join(support.Unsupported, ", ")}, {"INCONCLUSIVE", strings.Join(support.Unknown, ", ")}, {"note", or(support.Note, "")},
		} {
			if line[1] != "" {
				_, _ = io.WriteString(h.Stdout, line[0]+": "+line[1]+"\n")
			}
		}
		return status(1)
	})
}

func or(value *string, other string) string {
	if value == nil {
		return other
	}
	return *value
}

// lockfileSupport gives osv-scanner an empty file of each format, offline. A
// scanner that has a reader says that it could not extract anything from it.
// Only those words are support: any other answer may be a scanner that broke.
func (r *run) lockfileSupport() (lockfileSupport, error) {
	support := lockfileSupport{Formats: osvFormats, Unsupported: []string{}, Unknown: []string{}}
	scanner := r.tools.Resolve("osv-scanner")
	if scanner == "" {
		note := "osv-scanner unavailable"
		support.Note = &note
		return support, nil
	}
	support.Scanner = &scanner
	if version := versionLine(r.tools.Probed(r.ctx, scanner, "--version")); version != "" {
		support.Version = &version
	}
	dir, err := r.scratch("formats.")
	if err != nil {
		return support, err
	}
	cwd, err := r.scratch("cwd.")
	if err != nil {
		return support, err
	}
	cfgDir, err := r.scratch("osvcfg.")
	if err != nil {
		return support, err
	}
	cfg := cfgDir + "/osv-scanner.toml"
	if err := os.WriteFile(cfg, nil, 0o600); err != nil {
		return support, err
	}
	for _, name := range osvFormats {
		path := dir + "/" + name
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			return support, err
		}
		cmd := r.tools.Probed(r.ctx, scanner, "scan", "source", "--offline", "--format", "json", "--config="+cfg, "--lockfile="+path)
		cmd.Dir = cwd
		_, stderr, code := output(cmd)
		says := func(text string) bool { return strings.Contains(string(stderr), text) }
		switch {
		case says("could not determine extractor"):
			support.Unsupported = append(support.Unsupported, name)
		case says("extraction failed on specified lockfile"), says(noPackages):
		default:
			support.Unknown = append(support.Unknown, name)
			if support.Note == nil {
				note := fmt.Sprintf("%s: probe returned %d %s", name, code, extract(stderr, 120))
				support.Note = &note
			}
		}
		_ = os.Remove(path)
	}
	support.OK = len(support.Unsupported)+len(support.Unknown) == 0
	return support, nil
}
