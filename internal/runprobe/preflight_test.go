package runprobe

import (
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/roots"
)

func TestSandboxAudit(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/safe-audit"
	r := roots.Roots{Home: dir, Cache: dir}
	// The probe inherits neither caller input nor the ambient proxy.
	const stub = `#!/usr/bin/bash
set -eu
if read -r line;then exit 92;fi
[[ ! -v HTTPS_PROXY && $# == 8 && $1 == --no-init && $2 == package-audit && $3 == fixture@1.2.3 &&
   $4 == --ecosystem && $6 == --installer && $8 == --json ]] || exit 93
case "$5/$7" in
 npm/npm|npm/bun|python/uv|python/pipx) ;;
 *) exit 94;;
esac
`
	t.Setenv("HTTPS_PROXY", "fixture")
	for _, tc := range []struct {
		kind, body string
		code       int
		status     string
	}{
		{"npm", `{"verdict":"GO"}`, 0, "removable"},
		{"bun", `{"verdict":"WARN","warn_causes":["socket_unavailable","osv_affected"]}`, 10, "keep"},
		{"uv", `{"verdict":"WARN","warn_causes":["socket_rate_limited"]}`, 10, "unknown"},
		{"pipx", `{"verdict":"BLOCK"}`, 20, "review-urgent"},
		{"npm", `{"verdict":"GO","warn_causes":["unexpected"]}`, 0, "unknown"},
		{"npm", `{"verdict":"BLOCK","verdict":"GO"}`, 0, "unknown"},
		{"npm", "{", 20, "unknown"},
	} {
		script := stub + "echo '" + tc.body + "'\nexit " + strconv.Itoa(tc.code) + "\n"
		if err := os.WriteFile(path, []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
		status, code := sandboxAudit(r, path, "fixture@1.2.3", tc.kind, 5*time.Second)
		if code != tc.code || status != tc.status {
			t.Fatal(tc, status, code)
		}
	}
	if err := os.WriteFile(path, []byte(stub+"sleep 5\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, code := sandboxAudit(r, path, "fixture@1.2.3", "npm", 50*time.Millisecond); code != 124 {
		t.Fatal(code)
	}
}
