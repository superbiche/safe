package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"
)

func TestNativeAudit(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	t.Setenv("PATH", "/missing")
	invoke := func(want int, text, diagnostic string, args ...string) {
		t.Helper()
		var out, diag bytes.Buffer
		in := strings.NewReader("caller")
		rc := run(append([]string{"run"}, args...), in, &out, &diag)
		if rc != want || in.Len() != 6 || out.String() != text || diag.String() != diagnostic {
			t.Fatalf("%q: rc=%d stdout=%d bytes stderr=%q stdin left=%d", args, rc, out.Len(), diag.String(), in.Len())
		}
	}
	invoke(0, "no audit log yet\n", "", "--no-init", "audit", "--since", "invalid")
	invoke(1, "", runError+"--since requires a value\n", "--no-init", "audit", "--since")
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("read-only startup changed home: %v %v", entries, err)
	}
	invoke(0, "", "", "audit")
	log := home + "/.local/share/safe/run/audit.log"
	old := "2000-01-01T00:00:00Z | REFUSED old\n"
	future := "2999-01-01T00:00:00Z | OK\n"
	raw := "bad | BLOCKED\xff\x00\n"
	large := "2999-01-01T00:00:00Z | VERSION_MISMATCH " + strings.Repeat("x", 160000)
	if err := os.WriteFile(log, []byte(old+future+raw+large), 0600); err != nil {
		t.Fatal(err)
	}
	invoke(0, old+future+raw+large+"\n", "", "audit")
	invoke(0, old+raw+large+"\n", "", "audit", "--blocked", "--since", "bogus", "--since", "")
	invoke(0, large+"\n", "", "audit", "--since", "--blocked", "--blocked", "--since", "24h")
	for _, spec := range []string{"0s", "60m", "2 hours", "1d", "08w"} {
		invoke(0, future+large+"\n", "", "audit", "--since", spec)
	}
	invoke(1, "", runError+"invalid --since value\n", "audit", "--since", "2-1w")
	invoke(1, "", runError+"unknown flag: --bad\n", "audit", "--bad")
	if rc := nativeRun([]string{"audit"}, failedDiscoveryWriter{}, &bytes.Buffer{}); rc != 1 {
		t.Fatal(rc)
	}
}

func TestAuditCutoff(t *testing.T) {
	for spec, want := range map[string]int64{"08m": 480, "2 hours": 7200, "1 second": 1, "1h": 3600} {
		got, err := auditCutoff(spec, time.Unix(10000, 999))
		if err != nil || got != 10000-want {
			t.Fatalf("%q: %d %v", spec, got, err)
		}
	}
}
