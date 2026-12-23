package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/roots"
)

func TestRetiredTransferModes(t *testing.T) {
	previous := loadRoots
	loadRoots = func() (roots.Roots, error) {
		t.Fatal("looked up roots for a retired transfer")
		return roots.Roots{}, os.ErrInvalid
	}
	t.Cleanup(func() { loadRoots = previous })
	for _, startup := range []string{"init", "skip"} {
		for _, words := range [][]string{
			{"import", "file"}, {"import", "file", "--dry-run"},
			{"sign", "dir"}, {"private-sign", "dir"},
			{"follow", "dir"}, {"preview", "dir"}, {"private-follow", "dir"}, {"private-preview", "dir"},
			{"signer-add", strings.Repeat("a", 40)}, {"signer-remove", strings.Repeat("b", 64)},
		} {
			in := strings.NewReader("caller")
			var out, diag strings.Builder
			args := append([]string{"run-transfer", startup}, words...)
			if rc := run(args, in, &out, &diag); rc != 2 || in.Len() != 6 || out.Len() != 0 || diag.Len() != 0 {
				t.Fatal(args, rc, in.Len(), out.String(), diag.String())
			}
		}
	}
}

func TestRunTransfer(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	for _, a := range [][]string{
		{}, {"init"}, {"init", "add"}, {"skip", "export", "--sign"}, {"other", "export"},
		{"skip", "private-export", "--sign"}, {"checked-init", "import", "--bad"},
		{"checked-init", "sign"}, {"checked-init", "private-sign"}, {"checked-init", "private-follow"},
		{"checked-init", "private-preview", ""}, {"checked-skip", "signer-add"},
		{"checked-init", "signer-remove", "a", "b"}, {"checked-skip", "preview", ""},
		{"checked-skip", "follow", "x", "--dry-run"}, {"checked-checked-init", "import", "file"},
	} {
		var out, diag bytes.Buffer
		if rc := runTransfer(a, nil, &out, &diag); rc != 2 || out.Len() != 0 {
			t.Fatal(a, rc, out.String())
		}
	}
	for _, startup := range []string{"skip", "init"} {
		for _, verb := range []string{"export", "private-export"} {
			var out, diag bytes.Buffer
			in := strings.NewReader("caller")
			rc := run([]string{"run-transfer", startup, verb}, in, &out, &diag)
			fields := strings.Split(out.String(), "\x00")
			if rc != 0 || in.Len() != 6 || len(fields) != 7 || fields[0] != "run-transfer/1" || fields[1] != verb || fields[2] != "0" ||
				!json.Valid([]byte(fields[3])) || fields[4] != fmt.Sprintf("%x", sha256.Sum256([]byte(fields[3]))) || fields[5] != "end" || fields[6] != "" {
				t.Fatal(startup, verb, rc, fields, diag.String())
			}
		}
	}
	if contents, err := os.ReadDir(home); err != nil || len(contents) != 0 {
		t.Fatal(contents, err)
	}
}

func TestPresentExport(t *testing.T) {
	const host = `{"schema":"safe-host-allow-export/1","exported":"2026-03-01","packages":{"z":{"n":9007199254740993},"a":{}},"install_allowances":[],"closure_allowances":[]}`
	const private = `{"schema":"safe-private-registries-export/2","host":"alpha","exported_at":"2026-03-01T04:05:06+01:00","registries":{}}`
	frame := func(verb, code, body string) string {
		return strings.Join([]string{"run-transfer/1", verb, code, body, fmt.Sprintf("%x", sha256.Sum256([]byte(body))), "end", "rc=0", "end", ""}, "\x00")
	}
	for verb, doc := range map[string]string{"export": host, "private-export": private} {
		t.Run(verb, func(t *testing.T) {
			check := func(input, wantCode, wantBody string) {
				t.Helper()
				var out reportBuffer
				var diag, receipt bytes.Buffer
				rc := presentReport([]string{verb}, strings.NewReader(input), &out, &diag, &receipt)
				if !out.closed || diag.Len() != 0 || out.String() != wantBody {
					t.Fatalf("unexpected output: %d bytes, diagnostics %q", out.Len(), diag.String())
				}
				if wantCode == "" {
					if rc != 3 || receipt.Len() != 0 {
						t.Fatalf("accepted invalid frame: %d %q", rc, receipt.String())
					}
				} else if rc != 0 || receipt.String() != "run-present/1\x00"+verb+"\x00"+wantCode+"\x00end\x00" {
					t.Fatalf("bad receipt: %d %q", rc, receipt.String())
				}
			}
			for _, body := range []string{doc, " \n" + doc + "\n\n", doc + strings.Repeat(" ", 1<<20)} {
				check(frame(verb, "0", body), "0", body)
			}
			check(frame(verb, "1", ""), "1", "")
			good := frame(verb, "0", doc)
			for _, bad := range []string{
				"", good[:len(good)-1], good + "extra\x00", strings.Replace(good, "rc=0", "rc=3", 1),
				strings.Replace(good, verb+"\x00", "sign\x00", 1), strings.Replace(good, "run-transfer/1", "run-report/1", 1),
				strings.Replace(good, doc, doc+" ", 1), frame(verb, "1", doc), frame(verb, "102", ""), frame(verb, "00", doc),
			} {
				check(bad, "", "")
			}
			for _, bad := range []string{
				"", "null", doc + " {}", host + private, `{"schema":"bad",` + doc[1:], `{"extra":true,` + doc[1:],
				strings.Replace(doc, "2026-03-01", "2026-02-29", 1), strings.Replace(doc, "{}", "{\"name\":\"\xff\"}", 1),
			} {
				check(frame(verb, "0", bad), "", "")
			}
			other := private
			changes := [][2]string{
				{`"packages":{`, `"Packages":{`}, {`"a":{}`, `"\u007a":{}`},
				{`[]`, `null`}, {`"closure_allowances":[]`, `"closure_allowances":{}`},
			}
			if verb == "private-export" {
				other = host
				changes = [][2]string{{"alpha", ""}, {"alpha", "../bad"}, {"exported_at", "EXPORTED_AT"}, {"{}", "null"}, {"{}", `{"p":{},"p":{}}`}}
			}
			check(frame(verb, "0", other), "", "")
			for _, pair := range changes {
				check(frame(verb, "0", strings.Replace(doc, pair[0], pair[1], 1)), "", "")
			}
		})
	}
}

func TestCheckRunTransfer(t *testing.T) {
	empty := fmt.Sprintf("%x", sha256.Sum256(nil))
	reply := func(verb, code, body string) string {
		return strings.Join([]string{"run-transfer/2", verb, code, body, fmt.Sprintf("%x", sha256.Sum256([]byte(body))), "end", "rc=0", "end", ""}, "\x00")
	}
	for _, tc := range []struct {
		verb     string
		operator bool
	}{
		{"sign", true}, {"private-sign", true}, {"import", true}, {"import-preview", false},
		{"preview", false}, {"follow", false}, {"private-preview", false}, {"private-follow", false},
		{"signer-add", true}, {"signer-remove", true},
	} {
		t.Run(tc.verb, func(t *testing.T) {
			check := func(input, want string) {
				t.Helper()
				var out, diag bytes.Buffer
				rc := run([]string{"run-transfer-check", tc.verb}, strings.NewReader(input), &out, &diag)
				if want == "" {
					if rc != 3 || out.Len()+diag.Len() != 0 {
						t.Fatalf("accepted malformed input: rc=%d out=%q diag=%q", rc, out.String(), diag.String())
					}
				} else if rc != 0 || diag.Len() != 0 || out.String() != "run-transfer-check/1\x00"+tc.verb+"\x00"+want+"\x00end\x00" {
					t.Fatalf("rc=%d out=%q diag=%q", rc, out.String(), diag.String())
				}
			}
			good := reply(tc.verb, "0", "")
			check(good, "0")
			check(reply(tc.verb, "1", ""), "1")
			want := ""
			if tc.operator {
				want = "102"
			}
			check(reply(tc.verb, "102", ""), want)
			for _, bad := range []string{
				"", good[:len(good)-1], good + "extra\x00", strings.Replace(good, "rc=0", "rc=3", 1),
				strings.Replace(good, "/2", "/1", 1), strings.Replace(good, empty, "bad", 1),
				strings.Replace(good, "end", "cut", 1), reply(tc.verb, "0", "private-marker"),
				reply(tc.verb, "1", "private-marker"), reply(tc.verb, "00", ""), reply(tc.verb, "100", ""),
			} {
				check(bad, "")
			}
			for _, other := range []string{"sign", "import", "import-preview", "preview", "follow", "private-preview", "private-follow", "signer-add", "signer-remove"} {
				if other != tc.verb {
					check(reply(other, "0", ""), "")
				}
			}
		})
	}
	for _, args := range [][]string{nil, {"export"}, {"private-export"}, {"unknown"}, {"follow", "file"}} {
		var out bytes.Buffer
		if rc := checkRunTransfer(args, strings.NewReader(reply("follow", "0", "")), &out); rc != 2 || out.Len() != 0 {
			t.Fatal(args, rc, out.String())
		}
	}
	if checkRunTransfer([]string{"sign"}, strings.NewReader(reply("sign", "0", "")), failedDiscoveryWriter{}) != 3 {
		t.Fatal("lost completion receipt")
	}
}

func TestCheckedTransfer(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	file := t.TempDir() + "/my import"
	if err := os.WriteFile(file, []byte(`{"schema":"safe-host-allow-export/1","packages":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"checked-init", "import", file, "--dry-run"}, {"checked-skip", "import-preview", file},
		{"checked-init", "import-preview", "--bad"}, {"init", "import-preview", file, "--dry-run"},
		{"checked-init", "export"}, {"checked-skip", "private-export"},
	} {
		var out bytes.Buffer
		if rc := runTransfer(args, nil, &out, &out); rc != 2 || out.Len() != 0 {
			t.Fatal(args, rc, out.String())
		}
	}
	for _, tc := range []struct {
		args []string
		code string
	}{
		{[]string{"checked-init", "import-preview", "--dry-run", file, "--dry-run"}, "0"},
		{[]string{"checked-skip", "import-preview", file + ".missing", "--dry-run"}, "1"},
		{[]string{"checked-init", "import", file}, "102"},
		{[]string{"checked-skip", "import", file + ".missing"}, "1"},
		{[]string{"checked-init", "import-preview", file, "--dry-run"}, "0"},
		{[]string{"checked-init", "preview", "--dry-run"}, "0"},
		{[]string{"checked-skip", "follow", home + "/not here"}, "0"},
		{[]string{"checked-skip", "follow", file}, "1"},
		{[]string{"checked-skip", "private-preview", file}, "1"},
		{[]string{"checked-init", "sign", home}, "102"},
		{[]string{"checked-skip", "private-sign", home}, "102"},
		{[]string{"checked-init", "signer-add", strings.Repeat("a", 40)}, "102"},
		{[]string{"checked-skip", "signer-remove", strings.Repeat("b", 64)}, "102"},
		{[]string{"checked-init", "preview", home}, "0"},
		{[]string{"checked-skip", "follow", home}, "0"},
		{[]string{"checked-skip", "private-preview", home}, "0"},
		{[]string{"checked-init", "private-follow", home}, "0"},
	} {
		var out, checked, diag bytes.Buffer
		in := strings.NewReader("caller")
		rc := runTransfer(tc.args, in, &out, &diag)
		if rc != 0 || in.Len() != 6 {
			t.Fatal(tc.args, rc, diag.String())
		}
		out.WriteString("rc=0\x00end\x00")
		verb := tc.args[1]
		if rc := checkRunTransfer([]string{verb}, &out, &checked); rc != 0 || checked.String() != "run-transfer-check/1\x00"+verb+"\x00"+tc.code+"\x00end\x00" {
			t.Fatal(tc.args, rc, checked.String(), diag.String())
		}
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
}
