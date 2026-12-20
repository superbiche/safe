package runprobe

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/roots"
)

func TestScannerSelection(t *testing.T) {
	dir := t.TempDir()
	r := roots.Roots{Home: dir, Config: dir}
	first, second, local := dir+"/syft one", dir+"/syft two", dir+"/.local/bin/grype"
	for _, path := range []string{first, second, local, dir + "/syft"} {
		write(t, path, "#!/bin/sh\nexit 1\n")
	}
	t.Chdir(dir)
	t.Setenv("PATH", dir)
	cache := dir + "/audit/tools.json"
	write(t, cache, fmt.Sprintf(`{"z":{"syft":%q,"grype":"./grype"},"a":{"syft":%q}}`, first, second))
	if syft, grype := scannerPaths(r); syft != first || grype != local {
		t.Fatal(syft, grype)
	}
	for _, bad := range []string{`{"a":{"syft":"./syft"}}`, fmt.Sprintf(`{"a":{"syft":%q,"syft":%q}}`, first, second)} {
		write(t, cache, bad)
		if syft, grype := scannerPaths(r); syft != "" || grype != local {
			t.Fatal(syft, grype)
		}
	}
}

func TestCriticalMatches(t *testing.T) {
	for _, bad := range []string{"", `{}`, `{} {}`, `{"matches":null}`, `{"matches":[null]}`, `{"matches":[{"vulnerability":{}}]}`, `{"matches":[],"matches":[]}`, `{"matches":[{"vulnerability":{"severity":"HIGH","severity":"CRITICAL"}}]}`} {
		if _, ok := criticalMatches([]byte(bad)); ok {
			t.Fatal(bad)
		}
	}
	if n, ok := criticalMatches([]byte(`{"matches":[{"vulnerability":{"severity":"critical"}},{"vulnerability":{"severity":"High"}},{"vulnerability":{"severity":"CRITICAL"}}]}`)); !ok || n != 2 {
		t.Fatal(n, ok)
	}
}

func TestScanContainer(t *testing.T) {
	for _, tc := range []struct{ name, want, calls string }{
		{"missing", "skipped", ""},
		{"cancel", "skipped", ""},
		{"inventory failure", "skipped", "syft"},
		{"empty", "skipped", "syft"},
		{"no grype", "skipped", "syft"},
		{"malformed", "skipped", "syft grype"},
		{"scan failure", "skipped", "syft grype"},
		{"clean", "0", "syft grype"},
		{"critical", "1:critical", "syft grype grype"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			t.Chdir(d)
			r := roots.Roots{Home: d, Config: d, Cache: d}
			if err := os.Mkdir("tmp", 0700); err != nil {
				t.Fatal(err)
			}
			if tc.name != "missing" {
				write(t, d+"/.local/bin/syft", `#!/bin/sh
set -e
[ "$*" = "podman:fixture -o cyclonedx-json" ]
echo syft >>calls
[ "$MODE" != empty ] || exit 0
echo '{}'
[ "$MODE" != "inventory failure" ]
`)
			}
			if tc.name != "no grype" {
				write(t, d+"/.local/bin/grype", `#!/bin/sh
set -e
[ "$(stat -c %a "${1#sbom:}")" = 600 ]
[ "$(cat "${1#sbom:}")" = '{}' ]
echo grype >>calls
if [ "$2" = --fail-on ];then echo 'critical report';echo 'critical summary' >&2;exit 2;fi
case "$MODE" in
 critical) echo '{"matches":[{"vulnerability":{"severity":"Critical"}}]}';;
 malformed) echo '{}';;
 *) echo '{"matches":[]}'; [ "$MODE" != "scan failure" ];;
esac
`)
			}
			var report bytes.Buffer
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.name == "cancel" {
				cancel()
			}
			got := ScanContainer(ctx, r, []string{"PATH=/usr/bin:/bin", "MODE=" + tc.name}, "fixture", &report)
			calls, _ := os.ReadFile("calls")
			files, err := os.ReadDir("tmp")
			if err != nil || len(files) != 0 || got != tc.want || strings.Join(strings.Fields(string(calls)), " ") != tc.calls {
				t.Fatal(got, string(calls), files, err, report.String())
			}
			for _, text := range []string{"critical report", "critical summary"} {
				if strings.Contains(report.String(), text) != (tc.name == "critical") {
					t.Fatal(report.String())
				}
			}
		})
	}
}
