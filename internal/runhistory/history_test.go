package runhistory

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
)

func TestSince(t *testing.T) {
	for spec, want := range map[string]string{"24h": "24 hours ago", "0008w": "8 weeks ago", "2 hours": "2 hours ago", "1d": "1 days ago", "0s": "0 seconds ago", "10m": "10 minutes ago", "": "", "1-2w": "", "9223372036854775808s": ""} {
		got, err := Since(spec)
		if got != want || (err != nil) != (want == "") {
			t.Errorf("%q: %q, %v", spec, got, err)
		}
	}
}

func TestAudit(t *testing.T) {
	cutoff := int64(1772323200)
	pre := "2026-03-01T01:59:59+02:00 | BLOCKED\n"
	east := "2026-03-01T02:00:00+02:00 | REFUSED\n"
	west := "2026-02-28T19:00:00-05:00 | VERSION_MISMATCH\n"
	after := "2026-03-01T00:00:00.01Z | OK " + strings.Repeat("x", 130000) + "\xff\x00\n"
	bad := "2026-02-30T00:00:00Z | BLOCKED\n2026-03-01T20:01:02+00:60 | OK\njunk\n"
	all := pre + after + bad + west + east
	for _, tc := range []struct {
		blocked bool
		since   *int64
		want    string
	}{
		{false, nil, all}, {true, nil, pre + strings.SplitAfter(bad, "\n")[0] + west + east},
		{false, &cutoff, after + west + east}, {true, &cutoff, west + east},
	} {
		var out strings.Builder
		if err := Audit(strings.NewReader(strings.TrimSuffix(all, "\n")), &out, tc.blocked, tc.since); err != nil || out.String() != tc.want {
			t.Errorf("blocked %t, since %v: got %d bytes, want %d, err=%v", tc.blocked, tc.since, out.Len(), len(tc.want), err)
		}
	}
	if Audit(iotest.ErrReader(io.ErrUnexpectedEOF), io.Discard, false, nil) == nil {
		t.Fatal("lost read error")
	}
}

func TestStoreAndDigest(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "store")
	if storeCount(p) != "0" || !strings.Contains(digest(p), "no review") {
		t.Fatal("absent")
	}
	if err := os.Mkdir(p, 0700); err != nil {
		t.Fatal(err)
	}
	pipe := filepath.Join(d, "pipe")
	if err := syscall.Mkfifo(pipe, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(d, "link")
	file := filepath.Join(d, "file")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{p, pipe, link} {
		if storeCount(name) != malformed || !strings.Contains(digest(name), "UNREADABLE") {
			t.Errorf("not marked: %q", name)
		}
	}
	for _, test := range []struct{ body, cnt, review string }{
		{"{}", malformed, "UNREADABLE"}, {`{"packages":[] }`, malformed, "UNREADABLE"},
		{`{"packages":{},"packages":{}}`, malformed, "UNREADABLE"},
		{`{"packages":{}} {}`, malformed, "UNREADABLE"},
		{`{"packages":{"a":1,"b":null},"summary":{"removable":0,"review-urgent":"00"}}`, "2", "nothing actionable (reviewed unknown date)"},
		{`{"packages":{},"summary":{"removable":"08","review-urgent":1},"generated":"2026-01-01T17:00:00Z"}`, "0", "08 removable, 1 review-urgent (reviewed 2026-01-01)"},
		{`{"summary":{"removable":false,"review-urgent":0}}`, malformed, "UNREADABLE"},
	} {
		if err := os.WriteFile(file, []byte(test.body), 0600); err != nil {
			t.Fatal(err)
		}
		if got := storeCount(link); got != test.cnt {
			t.Errorf("%s count %q", test.body, got)
		}
		if got := digest(link); !strings.Contains(got, test.review) {
			t.Errorf("%s digest %q", test.body, got)
		}
	}
}

func TestStatus(t *testing.T) {
	d := t.TempDir()
	for i, store := range []string{"host-allow", "sandbox-known", "install-known", "blocked"} {
		if err := os.WriteFile(filepath.Join(d, store+".json"), []byte(`{"packages":{`+strings.Join([]string{`"a":1`, `"b":2`, `"c":3`}[:i], ",")+`}}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	probes := Probes{"example", []Image{{"good", true}, {"other", false}}, []Runner{{"npx", "linked", "/npx"}, {"bunx", "mise", "/bunx"}, {"uvx", "relative", ""}}}
	got := Status("1", d, "/log", d+"/review", probes)
	for _, part := range []string{"host-allow:     0", "sandbox-known:  1", "install-known:  2", "blocked:        3", "podman: example\nimages:\n  [x] good\n  [ ] other", "npx -> /npx", "bunx -> /bunx (mise", "uvx (not linked, and not asked of mise:"} {
		if !strings.Contains(got, part) {
			t.Errorf("missing %q in %q", part, got)
		}
	}
}

func TestAuditChunks(t *testing.T) {
	for _, raw := range []string{"", "\n", "a\r\n", strings.Repeat("\xff\x00", 1<<16), strings.Repeat("x", 32767) + "\n"} {
		var out strings.Builder
		want := raw
		if raw != "" && !strings.HasSuffix(raw, "\n") {
			want += "\n"
		}
		if err := Audit(iotest.DataErrReader(strings.NewReader(raw)), &out, false, nil); err != nil || out.String() != want {
			t.Errorf("%d bytes: got %d, err=%v", len(raw), out.Len(), err)
		}
	}
	// The first failed write must stop the read before the rest of the line.
	in := strings.NewReader(strings.Repeat("x", 1<<20))
	if err := Audit(in, auditClosed{}, false, nil); err != io.ErrClosedPipe || in.Len() == 0 {
		t.Errorf("read to end or lost output error: remaining=%d err=%v", in.Len(), err)
	}
}

type auditClosed struct{}

func (auditClosed) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
