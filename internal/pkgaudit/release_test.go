package pkgaudit

import (
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/auditcli"
)

func TestReadAgesRustGoAndPhp(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	old := now.Add(-10 * 24 * time.Hour).Format(time.RFC3339)
	young := now.Add(-12 * time.Hour).Format(time.RFC3339)

	a := &Auditor{
		now: func() time.Time { return now },
		request: func(_ io.Writer, args ...string) ([]byte, error) {
			url := args[len(args)-1]
			switch {
			case strings.HasSuffix(url, "/ac/me/acme-base"):
				return []byte(`{"name":"acme-base","vers":"1.0.0","pubtime":"` + old + `","yanked":false}` + "\n" +
					`{"name":"acme-base","vers":"1.1.0","pubtime":"` + young + `","yanked":false}` + "\n"), nil
			case strings.HasSuffix(url, "/acme.test/!upper/@v/v1.1.0.info"):
				return []byte(`{"Version":"v1.1.0","Time":"` + young + `"}`), nil
			case strings.HasSuffix(url, "/p2/acme/base.json"):
				return json.Marshal(map[string]any{
					"minified": "composer/2.0",
					"packages": map[string]any{
						"acme/base": []map[string]any{
							{"name": "acme/base", "version": "1.1.0", "published-time": young},
							{"version": "1.0.0", "published-time": old},
						},
					},
				})
			}
			return nil, errTestNotFound
		},
	}

	rustAges := a.readAges("rust", "acme-base", []string{"1.1.0", "1.0.0"})
	if rustAges.status != 0 || rustAges.youngest != "1.1.0" || rustAges.age("1.1.0") != 0 || rustAges.age("1.0.0") != 10 {
		t.Fatalf("unexpected rust ages: %+v", rustAges)
	}

	goAges := a.readAges("go", "acme.test/Upper", []string{"v1.1.0"})
	if goAges.status != 0 || goAges.youngest != "v1.1.0" || goAges.age("v1.1.0") != 0 {
		t.Fatalf("unexpected go ages: %+v", goAges)
	}

	phpAges := a.readAges("php", "acme/base", []string{"1.0.0", "1.1.0"})
	if phpAges.status != 0 || phpAges.youngest != "1.1.0" || phpAges.age("1.1.0") != 0 || phpAges.age("1.0.0") != 10 {
		t.Fatalf("unexpected php ages: %+v", phpAges)
	}
}

func TestExamineCooldownEnforcesRustGoAndPhp(t *testing.T) {
	old := noon.Add(-10 * 24 * time.Hour).Format(time.RFC3339)
	young := noon.Add(-12 * time.Hour).Format(time.RFC3339)

	for _, tc := range []struct {
		name      string
		eco       string
		spec      string
		environ   []string
		url       string
		body      string
		wantWarn  bool
		wantAsked bool
	}{
		{
			name:      "rust young warns under cooldown",
			eco:       "rust",
			spec:      "acme-base@1.1.0",
			url:       "https://index.crates.io/ac/me/acme-base",
			body:      `{"name":"acme-base","vers":"1.0.0","pubtime":"` + old + `","yanked":false}` + "\n" + `{"name":"acme-base","vers":"1.1.0","pubtime":"` + young + `","yanked":false}` + "\n",
			wantWarn:  true,
			wantAsked: true,
		},
		{
			name:      "go young warns under cooldown",
			eco:       "go",
			spec:      "acme.test/tool@v1.1.0",
			url:       "https://proxy.golang.org/acme.test/tool/@v/v1.1.0.info",
			body:      `{"Version":"v1.1.0","Time":"` + young + `"}`,
			wantWarn:  true,
			wantAsked: true,
		},
		{
			name:      "go GOPROXY=direct never contacts public proxy",
			eco:       "go",
			spec:      "acme.test/tool@v1.1.0",
			environ:   []string{"GOPROXY=direct"},
			url:       "https://proxy.golang.org/acme.test/tool/@v/v1.1.0.info",
			body:      `{"Version":"v1.1.0","Time":"` + young + `"}`,
			wantWarn:  false,
			wantAsked: false,
		},
		{
			name:      "php old passes cooldown",
			eco:       "php",
			spec:      "acme/base@1.0.0",
			url:       "https://repo.packagist.org/p2/acme/base.json",
			body:      `{"packages":{"acme/base":[{"name":"acme/base","version":"1.0.0","published-time":"` + old + `"}]}}`,
			wantWarn:  false,
			wantAsked: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newDesk(t, tc.environ...)
			d.configure(`{"install":{"cooldown_days":3,"socket":{"mode":"never"},"auto_allow_tolerate":["socket_disabled"]}}`)
			d.answers[tc.url] = tc.body
			q, err := d.ask(auditcli.PackageArgs{Ecosystem: tc.eco, Spec: tc.spec})
			if err != nil {
				t.Fatalf("ask: %v", err)
			}
			res, err := d.examine(q)
			if err != nil {
				t.Fatalf("examine: %v", err)
			}
			gotWarn := slices.Contains(res.Result.Causes, "release_too_new")
			if gotWarn != tc.wantWarn {
				t.Fatalf("verdict=%s causes=%v release=%q wantReleaseTooNew=%v", res.Result.Verdict, res.Result.Causes, res.Result.Lines.Release, tc.wantWarn)
			}
			askedURL := false
			for _, a := range d.asked {
				if strings.HasPrefix(a, tc.url) {
					askedURL = true
					break
				}
			}
			if askedURL != tc.wantAsked {
				t.Fatalf("asked %s = %v, want %v (asked=%v)", tc.url, askedURL, tc.wantAsked, d.asked)
			}
		})
	}
}

var errTestNotFound = &testErr{"404"}

type testErr struct{ msg string }

func (e *testErr) Error() string { return e.msg }
