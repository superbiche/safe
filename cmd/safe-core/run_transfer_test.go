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
