package auditmachine

import (
	"fmt"
	"strings"
)

// CoreTools is the ordered set required by setup and by machine scans.
// Other tools in the detection cache are optional or project-specific.
func CoreTools() []string { return []string{"osv-scanner", "grype", "syft"} }

// Missing resolves each selected project command with the same snapshot
// of the tool list, search paths and cache.
func (r Resolver) Missing(commands []string) []string {
	var absent []string
	for _, name := range commands {
		if r.Resolve(name) == "" {
			absent = append(absent, name)
		}
	}
	return absent
}

type Guidance struct {
	Action   string
	Output   string // setup's single stdout line
	Info     string
	Warnings []string
	Prompt   string
}

func installHint(name string) string {
	switch name {
	case "osv-scanner", "syft", "grype":
		label := map[string]string{"osv-scanner": "OSV-Scanner", "syft": "Syft", "grype": "Grype"}[name]
		return "install " + label + " from a verified release, or provide it through an audited scanner bundle"
	case "npm":
		return "install Node.js/npm from your trusted package manager; npm audit is provided by npm"
	case "composer":
		return "install Composer from your trusted package manager or a verified Composer release"
	case "cargo-audit", "govulncheck", "pip-audit":
		return "install a verified, pinned release of " + name
	default:
		return "install " + name + " from a trusted, verified source"
	}
}

// Setup never offers to install anything. A second check follows detection.
func SetupGuidance(machine string, absent []string, recheck bool) Guidance {
	g := Guidance{Action: "continue"}
	if len(absent) == 0 {
		if !recheck {
			g.Info = machine + ": required tools already present"
		}
		return g
	}
	g.Action = "fail"
	list := strings.Join(absent, " ")
	if recheck {
		g.Warnings = []string{machine + ": setup failed; still missing: " + list}
		return g
	}
	g.Output = "[safe audit] " + machine + " missing: " + list
	g.Warnings = []string{
		machine + ": setup no longer downloads or runs external installers",
		machine + ": install missing tools manually after verification, or provide a local scanner bundle with --bundle",
		machine + ": create bundles from an audited machine with: safe audit setup --create-bundle",
	}
	return g
}

// The shell supplies %q spellings for display only.
type ScanCheck struct {
	Machine, QuotedMachine, QuotedProject string
	ProjectTools, Terminal, AllowMissing  bool
	Copied                                bool // this machine reads a copy of its files, with its own tools
}

// Guidance keeps the partial-report option confined to project tools.
func (c ScanCheck) Guidance(absent []string) Guidance {
	machine := c.Machine
	if len(absent) == 0 {
		return Guidance{Action: "continue"}
	}
	list := strings.Join(absent, " ")
	if c.ProjectTools && c.AllowMissing {
		return Guidance{Action: "continue", Warnings: []string{
			machine + ": continuing without " + list + "; their coverage is reported as not run",
		}}
	}
	g := Guidance{Action: "skip"}
	scope, description := "required scanners", "partial audit"
	if c.ProjectTools {
		scope, description = "project audit tools", "incomplete ecosystem audit"
		where := machine
		if c.Copied {
			where = "this machine"
			g.Warnings = []string{machine + ": its files are copied and audited here, with the tools of this machine"}
		}
		g.Warnings = append(g.Warnings,
			where+" missing project audit tools for discovered ecosystems: "+list,
			machine+": without these tools, ecosystem CVE counts would be incomplete.",
			where+": install missing tools manually after verification:",
		)
	} else {
		g.Warnings = []string{
			machine + " missing required scanners: " + list,
			machine + ": install scanners manually after verification, or install an audited local bundle:",
		}
	}
	for _, tool := range absent {
		g.Warnings = append(g.Warnings, "  - "+tool+": "+installHint(tool))
	}
	if c.ProjectTools {
		g.Warnings = append(g.Warnings, machine+": then rerun:")
	} else {
		g.Warnings = append(g.Warnings, "  safe audit setup "+c.QuotedMachine+" --bundle <scanners.tar.gz>")
	}
	cmd := "  safe audit machine-audit --machine " + c.QuotedMachine
	if c.QuotedProject != "" {
		cmd += " --project " + c.QuotedProject
	}
	g.Warnings = append(g.Warnings, cmd)
	if !c.Terminal {
		g.Warnings = append(g.Warnings, machine+": skipping scan because "+scope+" are missing in non-TTY mode")
		return g
	}
	g.Action = "ask"
	g.Prompt = fmt.Sprintf("Proceed with %s on %s, or skip? [y/N] ", description, machine)
	return g
}

// The default, EOF and unfamiliar replies all skip. Keep the exact answer
// vocabulary of the existing prompts, without trimming or case folding.
func ScanAnswer(machine, answer string) Guidance {
	switch answer {
	case "y", "Y", "yes":
		return Guidance{Action: "continue"}
	case "", "n", "N", "no":
		return Guidance{Action: "skip", Warnings: []string{machine + ": scan skipped"}}
	default:
		return Guidance{Action: "skip", Warnings: []string{machine + ": unknown choice, scan skipped"}}
	}
}
