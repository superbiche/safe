package auditremote

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Tests run real subprocesses but resolve both client names only in the
// fixture. The command argument is recorded verbatim and never evaluated.
var testSession = Session{Home: "/test/home", Socket: "/test/socket"}

const standin = `#!/bin/sh
set -eu
[ "$HOME" = /test/home ] && [ "$SSH_AUTH_SOCK" = /test/socket ] || exit 99
printf '%s\0' "${0##*/}" "$@" >> "$TRACE"
if [ "${0##*/}" = scp ]; then
 if [ -n "${STALL:-}" ]; then
    echo started > "$STALL"
    /bin/sleep 30 &
    wait
 fi
 exit "${COPY_RC:-0}"
fi
for command do :; done
case "$command" in
 base=*) printf '%s\n' "$REMOTE_DIR"; exit "${ALLOC_RC:-0}" ;;
 "rm -rf -- "*) exit "${CLEAN_RC:-0}" ;;
 "mkdir -p "*) exit "${INSTALL_RC:-0}" ;;
 "bash -s -- "*) /bin/cat > "$SCRIPT"; /bin/cat "$REPLY" ;;
 *) printf 'reply'; /bin/cat ;;
esac
exit "${SSH_RC:-0}"
`

const temp = "/tmp/safe-audit.123456abcdef"

func setup(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, tool := range []string{"ssh", "scp"} {
		if err := os.WriteFile(dir+"/"+tool, []byte(standin), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	t.Setenv("HOME", "/test/other")
	t.Setenv("SSH_AUTH_SOCK", "/test/other.sock")
	t.Setenv("TRACE", dir+"/log")
	t.Setenv("SCRIPT", dir+"/script")
	t.Setenv("REMOTE_DIR", temp)
	t.Setenv("REPLY", dir+"/archive")
	for _, key := range []string{"SSH_RC", "COPY_RC", "CLEAN_RC", "ALLOC_RC", "STALL", "INSTALL_RC"} {
		t.Setenv(key, "")
	}
	return dir
}

func replyArchive(t *testing.T, dir string, names ...string) {
	t.Helper()
	f, err := os.Create(dir + "/archive")
	if err != nil {
		t.Fatal(err)
	}
	z := gzip.NewWriter(f)
	tw := tar.NewWriter(z)
	for _, name := range names {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: 2}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte("{}")); err != nil {
			t.Fatal(err)
		}
	}
	for _, err := range []error{tw.Close(), z.Close(), f.Close()} {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func call(t *testing.T, code int, want string, op string, params ...string) string {
	t.Helper()
	var out, diag bytes.Buffer
	rc := testSession.Run(t.Context(), append([]string{"17", op, "example"}, params...), strings.NewReader("input"), &out, &diag)
	if rc != code || out.String() != want {
		t.Fatalf("%s: got %d %q %q", op, rc, out.String(), diag.String())
	}
	return diag.String()
}

func TestCommands(t *testing.T) {
	for _, op := range []string{"batch", "capture", "terminal"} {
		t.Run(op, func(t *testing.T) {
			dir := setup(t)
			first, reply := "-o\x00BatchMode=yes", "reply"
			command := "a b'\n$c"
			expected := command
			if op == "terminal" {
				first = "-t"
				reply += "input"
			}
			if op != "batch" {
				expected = "bash -lc 'a b'\\''\n$c'"
			}
			t.Setenv("SSH_RC", "20")
			call(t, 20, reply, op, command)
			if got := read(t, dir+"/log"); got != "ssh\x00"+first+"\x00-o\x00ConnectTimeout=17\x00-o\x00ConnectionAttempts=1\x00--\x00example\x00"+expected+"\x00" {
				t.Fatalf("argv: %q", got)
			}
		})
	}
}

func TestRejectInvalid(t *testing.T) {
	dir := setup(t)
	for _, args := range [][]string{nil, {"10", "batch", "-host", "true"}, {"10", "batch", "", "true"}, {"-1", "batch", "host", "true"}, {"10", "batch", "host", "one", "two"}, {"10", "other", "host", "cmd"}, {"10", "stage", "host", "root", "relative", "source", "1"}, {"10", "stage", "host", "root", dir, "source", "bad"}} {
		if rc := testSession.Run(t.Context(), args, nil, nil, nil); rc != 2 {
			t.Fatalf("%v: %d", args, rc)
		}
	}
	if _, err := os.Stat(dir + "/log"); !os.IsNotExist(err) {
		t.Fatal("started transport")
	}
}

func TestTransfers(t *testing.T) {
	for _, op := range []string{"direct", "tunnel", "stage"} {
		t.Run(op, func(t *testing.T) {
			dir := setup(t)
			dest := dir + "/tree"
			args := []string{"dir with '\n", dest}
			names := []string{"sbom.json"}
			switch op {
			case "direct":
				names = append(names, "osv.json", "ecosystem-audits.json", "grype.json")
			case "tunnel":
				args = append(args, "local:name")
			case "stage":
				args = append(args, "source", "0")
				names = []string{"./project/pkg.json"}
			}
			replyArchive(t, dir, names...)
			call(t, 0, "staged\n", op, args...)
			for _, name := range names {
				if read(t, filepath.Join(dest, name)) != "{}" {
					t.Fatal("missing data")
				}
			}
			trace := read(t, dir+"/log")
			if read(t, dir+"/script") != "input" || !strings.Contains(trace, "bash -s -- 'dir with '\\''\n'") {
				t.Fatalf("transport %q", trace)
			}
			if op == "tunnel" && (!strings.Contains(trace, "scp\x00-o\x00BatchMode=yes\x00-o\x00ConnectTimeout=17\x00-o\x00ConnectionAttempts=1\x00-q\x00--\x00./local:name\x00example:"+temp+"/syft\x00") || !strings.Contains(trace, "'"+temp+"' 1\x00") || !strings.HasSuffix(trace, "rm -rf -- '"+temp+"'\x00")) {
				t.Fatalf("tunnel %q", trace)
			}
		})
	}
}

func TestIncompleteTransfers(t *testing.T) {
	dir := setup(t)
	dest := dir + "/tree"
	for _, names := range [][]string{{}, {"sbom.json"}, {"sbom.json", "grype.json", "osv.json", "ecosystem-audits.json", "extra"}} {
		replyArchive(t, dir, names...)
		call(t, 3, "", "direct", "project", dest)
	}
	replyArchive(t, dir, "sbom.json")
	t.Setenv("SSH_RC", "130")
	call(t, 130, "", "tunnel", "project", dest, "tool")
	if !strings.Contains(read(t, dir+"/log"), "rm -rf -- ") {
		t.Fatal("no cleanup")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("published incomplete tree")
	}
	if names, _ := filepath.Glob(dir + "/.transfer-*"); len(names) != 0 {
		t.Fatal("leaked spool")
	}
}

func TestUpload(t *testing.T) {
	for _, tc := range []struct {
		key string
		rc  int
	}{{"ALLOC_RC", 4}, {"COPY_RC", 4}, {"INSTALL_RC", 4}, {"CLEAN_RC", 0}} {
		t.Run(tc.key, func(t *testing.T) {
			dir := setup(t)
			t.Setenv(tc.key, "4")
			diagnostic := call(t, tc.rc, "", "bundle", "/local/bundle")
			trace := read(t, dir+"/log")
			if strings.Count(trace, "rm -rf -- ") != 1 || !strings.HasSuffix(trace, "rm -rf -- '"+temp+"'\x00") {
				t.Fatalf("cleanup %q", trace)
			}
			if (tc.key != "ALLOC_RC") != strings.Contains(trace, "example:"+temp+"/scanners.tar.gz\x00") || (tc.key == "INSTALL_RC" || tc.key == "CLEAN_RC") != strings.Contains(trace, "tar -xzf ") {
				t.Fatalf("unexpected steps %q", trace)
			}
			if tc.key == "CLEAN_RC" && !strings.Contains(diagnostic, "cleanup failed") {
				t.Fatal("missing warning")
			}
		})
	}
}

func TestUnexpectedAllocation(t *testing.T) {
	dir := setup(t)
	for _, bad := range []string{"", "/tmp", "/tmp/../" + temp, "banner\n" + temp, strings.Repeat("x", 8192)} {
		t.Setenv("REMOTE_DIR", bad)
		call(t, 3, "", "bundle", "/bundle")
	}
	trace := read(t, dir+"/log")
	if strings.Contains(trace, "scp\x00") || strings.Contains(trace, "rm -rf") {
		t.Fatal("used unrecognized directory")
	}
}

func TestCancelUpload(t *testing.T) {
	t.Run("cleaned", func(t *testing.T) { checkCanceledUpload(t, false) })
	t.Run("cleanup failed", func(t *testing.T) { checkCanceledUpload(t, true) })
}

func checkCanceledUpload(t *testing.T, cleanupFails bool) {
	var diag bytes.Buffer
	dir := setup(t)
	t.Setenv("STALL", dir+"/started")
	if cleanupFails {
		t.Setenv("CLEAN_RC", "1")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- testSession.Run(ctx, []string{"10", "bundle", "example", "/bundle"}, nil, nil, &diag) }()
	for ctx.Err() == nil {
		if _, err := os.Stat(dir + "/started"); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case rc := <-done:
		if rc != 130 || !strings.HasSuffix(read(t, dir+"/log"), "rm -rf -- '"+temp+"'\x00") {
			t.Fatal("interrupted upload did not attempt cleanup")
		}
		if strings.Contains(diag.String(), "cleanup failed") != cleanupFails {
			t.Fatalf("cleanup diagnostic: %q", diag.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("transfer did not stop")
	}
}
