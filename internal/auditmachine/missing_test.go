package auditmachine

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestRequiredTools(t *testing.T) {
	if got := CoreTools(); !slices.Equal(got, []string{"osv-scanner", "grype", "syft"}) {
		t.Fatal(got)
	}
	d := t.TempDir()
	cached := filepath.Join(d, "cached")
	for _, name := range []string{"npm", "cached"} {
		if err := os.WriteFile(filepath.Join(d, name), nil, 0700); err != nil {
			t.Fatal(err)
		}
	}
	r := Resolver{Caller: d, System: "/absent", Cached: Entry{"cargo-audit": &cached},
		Tools: []Tool{{Name: "npm", Class: "delegate"}, {Name: "cargo-audit", Class: "probed"}, {Name: "pip-audit", Class: "probed"}}}
	commands := []string{"npm", "composer", "cargo-audit", "pip-audit", "custom"}
	if got := r.Missing(commands); !slices.Equal(got, []string{"composer", "pip-audit", "custom"}) {
		t.Fatal(got)
	}
}

func TestSetupGuidance(t *testing.T) {
	for _, recheck := range []bool{false, true} {
		ok := SetupGuidance("host", nil, recheck)
		if ok.Action != "continue" || (ok.Info == "") != recheck || len(ok.Warnings) != 0 || ok.Prompt != "" {
			t.Fatal(ok)
		}
		g := SetupGuidance("host", CoreTools(), recheck)
		if g.Action != "fail" || g.Prompt != "" || g.Info != "" {
			t.Fatal(g)
		}
		if recheck {
			if g.Output != "" || !slices.Equal(g.Warnings, []string{"host: setup failed; still missing: osv-scanner grype syft"}) {
				t.Fatal(g)
			}
		} else if g.Output != "[safe audit] host missing: osv-scanner grype syft" || len(g.Warnings) != 3 || !strings.Contains(g.Warnings[2], "--create-bundle") {
			t.Fatal(g)
		}
	}
}

func TestScanGuidance(t *testing.T) {
	for _, project := range []bool{false, true} {
		missing := CoreTools()
		prompt := "Proceed with partial audit on my host, or skip? [y/N] "
		if project {
			missing = []string{"npm", "composer", "pip-audit", "cargo-audit", "govulncheck", "custom"}
			prompt = "Proceed with incomplete ecosystem audit on my host, or skip? [y/N] "
		}
		for _, tty := range []bool{false, true} {
			for _, allow := range []bool{false, true} {
				check := ScanCheck{
					Machine: "my host", QuotedMachine: `my\ host`, QuotedProject: `/a\ b`,
					ProjectTools: project, Terminal: tty, AllowMissing: allow,
				}
				if g := check.Guidance(nil); g.Action != "continue" || len(g.Warnings) != 0 || g.Prompt != "" {
					t.Fatal(g)
				}
				g := check.Guidance(missing)
				lines := strings.Join(g.Warnings, "\n")
				if project && allow {
					if g.Action != "continue" || g.Prompt != "" || len(g.Warnings) != 1 || !strings.Contains(lines, "reported as not run") {
						t.Fatal(g)
					}
					continue
				}
				if !strings.Contains(lines, `safe audit machine-audit --machine my\ host --project /a\ b`) || strings.Contains(lines, "--bundle") == project {
					t.Fatal(g)
				}
				for _, tool := range missing {
					if !strings.Contains(lines, "  - "+tool+": install ") {
						t.Fatal(lines)
					}
				}
				if tty {
					if g.Action != "ask" || g.Prompt != prompt {
						t.Fatal(g)
					}
				} else if g.Action != "skip" || g.Prompt != "" || !strings.Contains(lines, "non-TTY") {
					t.Fatal(g)
				}
			}
		}
	}
}

// The tools to install are those of the machine that reads the files.
func TestACopyIsAuditedWithTheToolsOfThisMachine(t *testing.T) {
	lines := strings.Join(ScanCheck{Machine: "far", QuotedMachine: "far", ProjectTools: true, Copied: true}.Guidance([]string{"npm"}).Warnings, "\n")
	for _, want := range []string{"far: its files are copied and audited here", "this machine missing project audit tools for discovered ecosystems: npm", "this machine: install", "--machine far"} {
		if !strings.Contains(lines, want) {
			t.Errorf("no %q in:\n%s", want, lines)
		}
	}
	if strings.Contains(lines, "far: install") || strings.Contains(lines, "far missing") {
		t.Error(lines)
	}
}

func TestScanAnswer(t *testing.T) {
	for _, answer := range []string{"y", "Y", "yes"} {
		if g := ScanAnswer("host", answer); g.Action != "continue" || len(g.Warnings) > 0 {
			t.Fatal(g)
		}
	}
	for _, answer := range []string{"", "n", "N", "no", "Yes", "YES", " y", "y ", "nope", "y\n"} {
		g := ScanAnswer("host", answer)
		unknown := !slices.Contains([]string{"", "n", "N", "no"}, answer)
		if g.Action != "skip" || g.Prompt != "" || len(g.Warnings) != 1 || strings.Contains(g.Warnings[0], "unknown choice") != unknown {
			t.Fatal(answer, g)
		}
	}
}
