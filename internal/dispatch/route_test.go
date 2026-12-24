package dispatch

import (
	"strings"
	"testing"
)

func TestSelect(t *testing.T) {
	for _, name := range []string{"safe", "safe-run", "safe-audit", "elsewhere"} {
		for _, cmd := range []string{"run", "audit", "gate", "install", "vendor", "status", "setup", "doctor", "explain", "report-fp", "ref"} {
			if got := Select(name, cmd, "--help"); got != (Route{cmd, 1}) {
				t.Errorf("%s %s: %+v", name, cmd, got)
			}
		}
	}
	for _, tc := range []struct {
		first, second, handler string
		skip                   int
	}{
		{"audit", "help", "audit-help", 2}, {"audit", "help\n", "audit", 1}, {"release", "follow", "release-follow", 2},
		{"release", "follow ", "release-usage", 1}, {"release", "", "release-usage", 1},
		{"--version", "", "version", 0}, {"version", "", "version", 0}, {"-v", "", "version", 0},
		{"", "", "help", 0}, {"-h", "", "help", 0}, {"help", "", "help", 0}, {"--help", "", "help", 0},
		{"-V", "", "implicit", 0}, {"alias", "", "implicit", 0}, {"audit-help", "", "implicit", 0},
		{"release-follow", "", "implicit", 0}, {"run\n", "install", "implicit", 0}, {strings.Repeat("x", 160000), "help", "implicit", 0},
	} {
		if got := Select("safe", tc.first, tc.second); got != (Route{tc.handler, tc.skip}) {
			t.Errorf("%q: %+v", tc.first, got)
		}
		if got := Select("safe-foo", tc.first, tc.second); got != (Route{"alias", 0}) {
			t.Fatal(got)
		}
	}
}
