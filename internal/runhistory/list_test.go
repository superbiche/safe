package runhistory

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestList(t *testing.T) {
	file := t.TempDir() + "/store"
	const data = `{"packages":{
		"zé":{"version":"2","added":"2026-01-02","scripts":{"postinstall":"hidden","install":"hidden"},"reason":"hidden"},
		"@s/a":{"version":"1","ecosystem":"python","block_override":{"advisories":["B","A","B"]},"scripts":{}},
		"end":{"scripts":null}
	}}`
	if err := os.WriteFile(file, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, file+".link"); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"host-allow", "scripts-allow", "block"} {
		body, err := List(kind, file+".link")
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(body, "\n")
		if len(lines) < 5 || !strings.HasPrefix(lines[0], "PACKAGE ") || !strings.HasPrefix(lines[1], "zé") ||
			!strings.HasPrefix(lines[2], "@s/a") || !strings.HasPrefix(lines[3], "end") || strings.Contains(body, "hidden") {
			t.Fatalf("%s: %q", kind, body)
		}
		switch kind {
		case "host-allow":
			if lines[1] != "zé@2"+strings.Repeat(" ", 36)+"npm      2026-01-02   " ||
				lines[2] != fmt.Sprintf("%-40s %-8s %-12s %s", "@s/a@1", "python", "null", "[BLOCK override: B, A, B]") ||
				!strings.Contains(body, "--ignore-scripts") {
				t.Fatal(body)
			}
		case "scripts-allow":
			if !strings.HasSuffix(lines[1], "install,postinstall") || !strings.HasSuffix(lines[2], " none") ||
				!strings.HasSuffix(lines[3], " unreviewed(fetch failed)") || !strings.Contains(body, "npm >= 12") {
				t.Fatal(body)
			}
		case "block":
			if len(lines) != 5 || lines[1] != "zé"+strings.Repeat(" ", 38)+"2026-01-02" {
				t.Fatal(body)
			}
		}
	}
}

func TestListReadErrors(t *testing.T) {
	file := t.TempDir() + "/store"
	for _, kind := range []string{"host-allow", "scripts-allow"} {
		if s, err := List(kind, file); err != nil || !strings.HasPrefix(s, "PACKAGE ") {
			t.Fatal(s, err)
		}
	}
	if _, err := List("block", file); err != os.ErrNotExist {
		t.Fatal(err)
	}
	if err := os.Symlink(file, file+".link"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(file+".fifo", 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{file + ".link", file + ".fifo", t.TempDir()} {
		if s, err := List("host-allow", path); err == nil || s != "" {
			t.Fatal(path, s, err)
		}
	}
	for _, data := range []string{"", "null", "{}", `{"packages":[]}`, `{"packages":{}} {}`, `{"packages":{"a":{},"\u0061":{}}}`,
		`{"packages":{"a":{},"b":false}}`, `{"packages":{"a":{"added":"\u0000"}}}`, `{"packages":{"a\nb":{}}}`,
		"{\"packages\":{\"\xff\":{}}}"} {
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		for kind := range lists {
			if s, err := List(kind, file); err == nil || s != "" {
				t.Fatalf("%s accepted %q", kind, data)
			}
		}
	}
}
