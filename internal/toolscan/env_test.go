package toolscan

import (
	"strings"
	"testing"
)

// The scanners and mise run under an environment built from four names (ticket 1682, B3), never the process's own.
func TestToolEnvIsBuiltNotInherited(t *testing.T) {
	t.Setenv("GRYPE_DB_VALIDATE_AGE", "false")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
	t.Setenv("SSL_CERT_FILE", "/nonexistent")
	t.Setenv("PATH", "/caller/planted:/usr/bin:/bin")
	env := toolEnv("/record/home", "/probe:/usr/bin:/bin", []string{"SYFT_CHECK_FOR_APP_UPDATE=false"})
	got := strings.Join(env, "\n")
	for _, bad := range []string{"GRYPE_DB_VALIDATE_AGE", "HTTPS_PROXY", "SSL_CERT_FILE", "/caller/planted"} {
		if strings.Contains(got, bad) {
			t.Fatalf("%s reached a tool: %v", bad, env)
		}
	}
	for _, want := range []string{"HOME=/record/home", "LC_ALL=C", "PATH=/probe:/usr/bin:/bin", "SYFT_CHECK_FOR_APP_UPDATE=false"} {
		if !strings.Contains(got, want) {
			t.Fatalf("%s missing from %v", want, env)
		}
	}
}
