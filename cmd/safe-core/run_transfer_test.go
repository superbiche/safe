package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestRunTransfer(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	file := t.TempDir() + "/my import"
	if err := os.WriteFile(file, []byte(`{"schema":"safe-host-allow-export/1","packages":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, a := range [][]string{{}, {"init"}, {"init", "add"}, {"skip", "export", "--sign"}, {"init", "import", "--bad"}, {"other", "export"}, {"init", "sign"}, {"init", "private-sign"}, {"skip", "private-export", "--sign"}, {"init", "private-follow"}, {"init", "private-preview", ""}, {"skip", "signer-add"}, {"init", "signer-remove", "a", "b"}, {"skip", "preview", ""}, {"skip", "follow", "x", "--dry-run"}} {
		var out, diag bytes.Buffer
		if rc := runTransfer(a, nil, &out, &diag); rc != 2 || out.Len() != 0 {
			t.Fatal(a, rc, out.String())
		}
	}
	for _, tc := range []struct {
		args []string
		code string
	}{
		{[]string{"skip", "signer-add", strings.Repeat("A", 40)}, "102"},
		{[]string{"init", "signer-remove", strings.Repeat("b", 64)}, "102"},
		{[]string{"init", "private-export"}, "0"},
		{[]string{"skip", "private-sign", home + "/private"}, "102"},
		{[]string{"init", "private-follow", home}, "0"},
		{[]string{"skip", "private-preview", file}, "1"},
		{[]string{"skip", "sign", home + "/unsigned"}, "102"},
		{[]string{"init", "preview", "--dry-run"}, "0"},
		{[]string{"skip", "follow", home + "/not here"}, "0"},
		{[]string{"skip", "follow", file}, "1"},
		{[]string{"skip", "export"}, "0"}, {[]string{"init", "import", file}, "102"},
		{[]string{"init", "import", file, "--dry-run"}, "0"}, {[]string{"skip", "import", file + ".missing"}, "1"},
	} {
		var out, diag bytes.Buffer
		in := strings.NewReader("caller")
		rc := run(append([]string{"run-transfer"}, tc.args...), in, &out, &diag)
		fields := strings.Split(out.String(), "\x00")
		if rc != 0 || in.Len() != 6 || len(fields) != 7 || fields[0] != "run-transfer/1" || fields[1] != tc.args[1] || fields[2] != tc.code || fields[4] != fmt.Sprintf("%x", sha256.Sum256([]byte(fields[3]))) || fields[5] != "end" || fields[6] != "" {
			t.Fatal(tc, rc, fields, diag.String())
		}
		if fields[1] == "export" || fields[1] == "private-export" {
			if !json.Valid([]byte(fields[3])) {
				t.Fatal(fields)
			}
		} else if fields[3] != "" {
			t.Fatal(fields)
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
