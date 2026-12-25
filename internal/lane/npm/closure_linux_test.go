package npm

import (
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/projectlane"
)

func TestAPlanOutsideAProjectHasWhatChangesTheResolution(t *testing.T) {
	for line, want := range map[string]string{
		"install a@1.0.0 -g": "a@1.0.0",
		"install --global a@1.0.0 --prefix /opt/x --omit=optional":    "a@1.0.0 --omit=optional",
		"install -g --prefix=/opt/x --yes --foreground-scripts -y a":  "a",
		"install -g --allow-scripts=a --registry=https://r.example a": "--registry=https://r.example a",
	} {
		words := strings.Fields(line)[1:]
		if got := strings.Join(withoutGlobal(words), " "); got != want {
			t.Errorf("npm %s: %q", line, got)
		}
	}
}

func TestOnlyPackagesOfTheRegistryArePlanned(t *testing.T) {
	for spec, name := range map[string]string{"": "", ".": "", "./tool.tgz": "", "user/repo": "", "git+https://git.example/x.git": "", "x@npm:git+ssh://y": ""} {
		cmd, r, _ := newCommand(t, "install")
		if files, stop := cmd.plans(r, strings.Fields(spec)); stop == nil || files != nil {
			t.Errorf("%q: planned", spec)
		} else if spec != "" && stop.Stake != spec+" is no package of the registry" {
			t.Errorf("%q: %s (%s)", spec, stop.Stake, name)
		}
	}
	// An alias is planned under its directory's name, and the gate judged the
	// package behind it. No npm is found here, so the plan ends after that.
	cmd, r, _ := newCommand(t, "install", "PATH=/nonexistent")
	if _, stop := cmd.plans(r, []string{"x@npm:@s/real@1.2.3", "b"}); stop == nil {
		t.Error("a plan without npm")
	}
	if len(r.Plan.Roots) != 2 || r.Plan.Roots[1] != (projectlane.NamedRoot{Name: "b"}) || r.Plan.Roots[0] != (projectlane.NamedRoot{Name: "@s/real", Version: "1.2.3"}) {
		t.Errorf("%+v", r.Plan.Roots)
	}
}

func TestTheReasonOfAFailedPlanIsNpmsFirstLine(t *testing.T) {
	said := "npm warn old\nnpm error code ETARGET\nnpm error notarget No matching version found for a@9.\nnpm error notarget more\n"
	if got := firstError([]byte(said)); got != "notarget No matching version found for a@9." {
		t.Errorf("%q", got)
	}
	if got := firstError(nil); got == "" {
		t.Error("no reason at all")
	}
}
