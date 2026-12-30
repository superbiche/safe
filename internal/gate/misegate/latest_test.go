package misegate

import (
	"slices"
	"testing"
)

type translatingGate struct {
	fakeGate
	translate func(c Check, origSpec, verb, pinPrefix string) (string, int)
	calls     []string
}

func (g *translatingGate) TranslateLatest(c Check, origSpec, verb, pinPrefix string) (string, int) {
	g.calls = append(g.calls, verb+":"+origSpec+"("+c.Ecosystem+":"+c.Package+",prefix="+pinPrefix+")")
	if g.translate != nil {
		return g.translate(c, origSpec, verb, pinPrefix)
	}
	return "", 0
}

func TestMiseTranslateLatestAndRewriteArgv(t *testing.T) {
	t.Run("use translates npm:fresh@latest and rewrites argv", func(t *testing.T) {
		g := &translatingGate{
			translate: func(c Check, origSpec, verb, pinPrefix string) (string, int) {
				if c.Ecosystem != "npm" || c.Package != "fresh" || pinPrefix != "npm:" {
					t.Fatalf("unexpected translate args: %+v prefix=%q", c, pinPrefix)
				}
				return "1.7.0", 0
			},
		}
		out := Run(g, []string{"use", "npm:fresh@latest"})
		if out.Code != 0 {
			t.Fatalf("code=%d want 0; said=%v", out.Code, g.said)
		}
		if got := g.audited(); got != "npm:fresh@1.7.0" {
			t.Fatalf("audited=%q want npm:fresh@1.7.0", got)
		}
		if len(g.brings) != 1 || g.brings[0].Package != "fresh@1.7.0" {
			t.Fatalf("brings=%+v want [fresh@1.7.0]", g.brings)
		}
		if want := []string{"use", "npm:fresh@1.7.0"}; !slices.Equal(out.Args, want) {
			t.Fatalf("Args=%v want %v", out.Args, want)
		}
	})

	t.Run("use preserves bracket options before @latest", func(t *testing.T) {
		g := &translatingGate{
			translate: func(Check, string, string, string) (string, int) { return "1.7.0", 0 },
		}
		out := Run(g, []string{"use", "npm:fresh[platform=linux]@latest"})
		if out.Code != 0 {
			t.Fatalf("code=%d want 0; said=%v", out.Code, g.said)
		}
		if want := []string{"use", "npm:fresh[platform=linux]@1.7.0"}; !slices.Equal(out.Args, want) {
			t.Fatalf("Args=%v want %v", out.Args, want)
		}
	})

	t.Run("exec rewrites tool spec and does not touch args after --", func(t *testing.T) {
		g := &translatingGate{
			translate: func(Check, string, string, string) (string, int) { return "1.7.0", 0 },
		}
		out := Run(g, []string{"exec", "npm:fresh@latest", "--", "npm", "exec", "npm:fresh@latest"})
		if out.Code != 0 {
			t.Fatalf("code=%d want 0; said=%v", out.Code, g.said)
		}
		want := []string{"exec", "npm:fresh@1.7.0", "--", "GATE", "npm", "exec", "npm:fresh@latest"}
		if !slices.Equal(out.Args, want) {
			t.Fatalf("Args=%v want %v", out.Args, want)
		}
	})

	t.Run("configured latest is not translated or rewritten", func(t *testing.T) {
		g := &translatingGate{
			fakeGate: fakeGate{
				ls: `{"npm:fresh":[{"version":"2.0.0","requested_version":"latest","installed":false}]}`,
			},
			translate: func(Check, string, string, string) (string, int) {
				t.Fatalf("config-sourced latest must not invoke TranslateLatest")
				return "", 0
			},
		}
		out := Run(g, []string{"install"})
		if out.Code != 0 {
			t.Fatalf("code=%d want 0; said=%v", out.Code, g.said)
		}
		if len(g.calls) != 0 {
			t.Fatalf("calls=%v want none", g.calls)
		}
		if out.Args != nil && !slices.Equal(out.Args, []string{"install"}) {
			t.Fatalf("Args=%v want unchanged [install]", out.Args)
		}
	})

	t.Run("translator refusal stops before Check and Brings", func(t *testing.T) {
		g := &translatingGate{
			translate: func(Check, string, string, string) (string, int) { return "", 100 },
		}
		out := Run(g, []string{"use", "npm:young@latest"})
		if out.Code != 100 {
			t.Fatalf("code=%d want 100", out.Code)
		}
		if len(g.checks) != 0 || len(g.brings) != 0 {
			t.Fatalf("expected no Check/Brings after refusal, got checks=%v brings=%v", g.checks, g.brings)
		}
	})
}
