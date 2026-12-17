package runprobe

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/roots"
)

func TestReviewClassification(t *testing.T) {
	script, err := os.ReadFile("../../bin/safe-run")
	set, _ := json.Marshal(infrastructure)
	if err != nil || !strings.Contains(string(script), "HOST_ALLOW_REVIEW_INFRA_CAUSES='"+string(set)+"'\n") {
		t.Fatal("infrastructure causes drift")
	}
	for _, tc := range []struct {
		code         int
		data, status string
	}{
		{0, `{"verdict":"GO","warn_causes":[]}`, "removable"},
		{20, `{"verdict":"BLOCK"}`, "review-urgent"},
		{10, `{"verdict":"WARN","warn_causes":["socket_auth_failed","osv_affecting"]}`, "keep"},
		{10, `{"verdict":"WARN","warn_causes":` + string(set) + `}`, "unknown"},
		{10, `{"verdict":"WARN","warn_causes":[]}`, "unknown"},
		{10, `{"verdict":"WARN","warn_causes":[null]}`, "unknown"},
		{0, `{"verdict":"GO","warn_causes":"bad"}`, "unknown"},
		{0, `{"verdict":"GO","warn_causes":["socket_error"]}`, "unknown"},
		{0, `{"verdict":"BLOCK","verd\u0069ct":"GO"}`, "unknown"},
		{0, `{"verdict":"GO"} {}`, "unknown"},
		{0, "", "unknown"}, {0, "garbage", "unknown"}, {0, `{"verdict":"BLOCK"}`, "unknown"},
		{124, `{"verdict":"GO"}`, "unknown"}, {127, "", "unknown"},
	} {
		status, a := classify([]byte(tc.data), tc.code)
		if status != tc.status || a.Exit != tc.code || !json.Valid(a.Causes) {
			t.Fatal(tc, status, a)
		}
	}
}

func TestReviewTimeout(t *testing.T) {
	d := t.TempDir()
	write(t, d+"/safe-audit", "#!/bin/sh\nprintf '{\"verdict\":\"GO\"}'\nexec /bin/sleep 20\n")
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	raw, code := Audit(ctx, roots.Roots{Home: d, Cache: d}, d+"/safe-audit")
	if code != 124 || len(raw) != 0 {
		t.Fatal(code, string(raw))
	}
}

func TestSignHostExport(t *testing.T) {
	dir := t.TempDir()
	r := roots.Roots{Home: dir, Cache: dir + "/cache"}
	t.Setenv("UNRELATED_EXPORT_SETTING", "ambient")
	t.Setenv("CODEX_CI", "fixture")
	path := dir + "/safe-run"
	if err := os.WriteFile(path, []byte(`#!/bin/sh
set -eu
test "$#" = 4 && test "$*" = '--no-init host-allow export --sign' || exit 1
test "$PATH" = /usr/bin:/bin
test "$HOME" = "${0%/*}"
test "$CODEX_CI" = fixture
test -z "${UNRELATED_EXPORT_SETTING+x}"
echo signing >&2
cat
`), 0700); err != nil {
		t.Fatal(err)
	}
	var out, diag strings.Builder
	if err := signHostExport(path, r, strings.NewReader("input"), &out, &diag); err != nil || out.String() != "input" || diag.String() != "signing\n" {
		t.Fatal(err, out.String(), diag.String())
	}
	if err := os.Symlink(path, dir+"/link"); err != nil {
		t.Fatal(err)
	}
	if err := signHostExport(dir+"/link", r, nil, &out, &diag); err == nil {
		t.Fatal("followed runner link")
	}
}
