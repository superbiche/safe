package toolscan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

// A tool that was not handed to the scan is missing, whatever the PATH the process was started with holds (ticket 1682, B3, security review): the scan looks up nothing.
func TestScanTakesNoToolFromTheProcessPath(t *testing.T) {
	dir := t.TempDir()
	ran := filepath.Join(dir, "ran")
	for _, name := range []string{"mise", "syft", "grype"} {
		body := "#!/bin/sh\necho " + name + " >> " + ran + "\nexit 0\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	r := Scan(context.Background(), Options{CacheDir: filepath.Join(dir, "cache"), Dir: dir, Home: dir, ToolPath: "/usr/bin:/bin", Producer: "test", Now: time.Now})
	if r.Error == nil || !strings.Contains(*r.Error, "syft and grype are both required (syft missing, grype missing)") {
		t.Fatalf("a scan handed no tool must report them missing: %v", r.Error)
	}
	if _, err := os.Stat(ran); err == nil {
		b, _ := os.ReadFile(ran)
		t.Fatalf("a tool found on the process PATH ran: %s", b)
	}
}
