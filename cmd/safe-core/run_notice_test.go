package main

import (
	"os"
	"strings"
	"testing"
)

func TestRunNotice(t *testing.T) {
	for kind, label := range map[string]string{"npm": "npx", "bun": "bunx", "uv": "uvx", "pipx": "pipx"} {
		t.Run(kind, func(t *testing.T) {
			useRoots(t, t.TempDir())
			r, _ := loadRoots()
			audit := r.Data + "/run/audit.log"
			var out, diag strings.Builder
			check := func(reason, input, code, msg string) {
				t.Helper()
				out.Reset()
				diag.Reset()
				rc := run([]string{"run-notice", kind, reason}, strings.NewReader(input), &out, &diag)
				want := strings.Join([]string{"run-notice/1", kind, reason, code, "end", ""}, "\x00")
				if rc != 0 || out.String() != want || diag.String() != msg+"\n" {
					t.Fatal(rc, out.String(), diag.String())
				}
			}
			check("proxy", "end\x00", "0", "[safe run] WARNING: --proxy ignored because network is disabled")
			if _, err := os.Stat(audit); !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if kind == "npm" {
				return
			}
			name := "Py_Name"
			if kind == "bun" {
				name = "@org/tool"
			}
			input := "interactive\x00" + name + "\x001.2.3\nprivate-marker\x00end\x00"
			check("pin", input, "0", runInfo+"host-allow ignored for "+label+" (no --ignore-scripts equivalent); using sandbox")
			raw, err := os.ReadFile(audit)
			suffix := " | " + label + " | " + name + "@1.2.3 private-marker | INFO | interactive | HOST_ALLOW_SKIPPED_NO_IGNORE_SCRIPTS | runner=" + label + "\n"
			if err != nil || strings.Count(string(raw), "\n") != 1 || !strings.HasSuffix(string(raw), suffix) {
				t.Fatal(err, string(raw))
			}
			if st, err := os.Stat(audit); err != nil || st.Mode().Perm() != 0600 {
				t.Fatal(st, err)
			}
			if err := os.Remove(audit); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(audit, 0700); err != nil {
				t.Fatal(err)
			}
			check("pin", input, "1", runError+"cannot append runner audit log; command not started")
		})
	}
}

func TestRunNoticeInvalid(t *testing.T) {
	useRoots(t, t.TempDir())
	r, _ := loadRoots()
	const valid = "non-tty\x00tool\x001.2.3\x00end\x00"
	for _, tc := range []struct{ kind, reason, input string }{
		{"bad", "proxy", "end\x00"}, {"bun", "proxy", valid}, {"bun", "proxy", ""}, {"bun", "bad", "end\x00"},
		{"npm", "pin", valid}, {"uv", "pin", "end\x00"}, {"bun", "pin", valid + "extra"},
		{"pipx", "pin", strings.Replace(valid, "non-tty", "other", 1)},
		{"bun", "pin", strings.Replace(valid, "tool", "Other", 1)},
		{"bun", "pin", strings.Replace(valid, "tool", "tool@2", 1)},
		{"bun", "pin", strings.Replace(valid, "1.2.3", "", 1)},
	} {
		var out, diag strings.Builder
		rc := run([]string{"run-notice", tc.kind, tc.reason}, strings.NewReader(tc.input), &out, &diag)
		if rc == 0 || out.Len()+diag.Len() != 0 {
			t.Fatal(tc, rc, out.String(), diag.String())
		}
	}
	if _, err := os.Stat(r.Data + "/run/audit.log"); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
