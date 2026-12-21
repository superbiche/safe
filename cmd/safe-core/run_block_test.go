package main

import (
	"os"
	"strings"
	"testing"
)

func TestRunBlock(t *testing.T) {
	dir := t.TempDir()
	for file, body := range map[string]string{"store": `{"packages":{}}`, "input": "P\n@Org/*\nbad name\n"} {
		if err := os.WriteFile(dir+"/"+file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		op, in, want string
		rc           int
	}{
		{"no", "", "", 2},
		{"import", "x|2026-03-01|end|", "", 3},
		{"add", "x|2026-03-01|end", "", 3},
		{"remove", "x|2026-02-29|end|", "", 3},
		{"add", "x@1|2026-03-01|end|", "", 3},
		{"add", " END |2026-03-01|end|", "add|end|1|end|", 0},
		{"remove", "END|2026-03-01|end|", "remove|end|0|end|", 0},
		{"import", "|2026-03-01|end|", "import||2|bad name|end|", 0},
	} {
		var out strings.Builder
		in := strings.NewReader(strings.ReplaceAll(tc.in, "|", "\x00"))
		if rc := runBlock([]string{tc.op, dir}, in, &out); rc != tc.rc || out.String() != strings.ReplaceAll(tc.want, "|", "\x00") {
			t.Errorf("%+v: %d %q", tc, rc, out.String())
		}
		if tc.rc == 0 {
			info, err := os.Stat(dir + "/candidate")
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatal(info, err)
			}
			if err := os.Remove(dir + "/candidate"); err != nil {
				t.Fatal(err)
			}
		} else if _, err := os.Stat(dir + "/candidate"); !os.IsNotExist(err) {
			t.Fatal("unexpected candidate")
		}
	}
}

func TestNativeBlock(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	path := home + "/.config/safe/run/blocked.json"
	invoke := func(want int, args ...string) string {
		t.Helper()
		var out, diag strings.Builder
		in := strings.NewReader("caller")
		if rc := run(append([]string{"run"}, args...), in, &out, &diag); rc != want || out.Len() != 0 || diag.Len() == 0 || in.Len() != 6 {
			t.Fatalf("%q: %d %q %q", args, rc, out.String(), diag.String())
		}
		return diag.String()
	}
	invoke(2, "block", "remove", "key", "extra")
	invoke(2, "block", "import", "input", "extra")
	invoke(1, "--no-init", "block", "add", "pkg")
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatal("cold writes", entries, err)
	}
	invoke(0, "block", "add", "@ORG/*")
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	write := func(path, raw string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	dir := home + "/input list"
	write(dir, " A | reason\r\n@Foo/Bar\nbad name\n")
	if note := invoke(0, "--no-init", "block", "import", dir); !strings.Contains(note, "skipping invalid package entry: bad name") || !strings.Contains(note, "3 entries") {
		t.Fatal(note)
	}
	invoke(0, "block", "rm", " A ")
	if raw := read(path); strings.Contains(raw, `"a":`) || !strings.Contains(raw, `"@org/*":`) || !strings.Contains(raw, `"@foo/bar":`) {
		t.Fatal(raw)
	}
	t.Chdir(home)
	t.Setenv("PATH", "/missing")
	write("list{1,2}", "Remote\n")
	invoke(0, "block", "import", "file://"+home+"/list{1,2}")
	if !strings.Contains(read(path), `"remote":`) {
		t.Fatal("URL was not fetched literally")
	}
	saved := read(path)
	if note := invoke(1, "block", "import", "file://"+home+"/missing-marker"); !strings.Contains(note, "blocklist download failed") || strings.Contains(note, "missing-marker") {
		t.Fatal(note)
	}
	for _, raw := range []string{"{", "[]", `{"packages":{"a":{},"a":{}}}`, "a\x00b", "\xff"} {
		write(dir, raw)
		invoke(1, "block", "import", dir)
	}
	invoke(1, "block", "add", "p@1")
	invoke(1, "block", "remove", "bad name")
	if read(path) != saved {
		t.Fatal("changed on failed edit")
	}
	if err := os.Rename(path, dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, path); err != nil {
		t.Fatal(err)
	}
	invoke(0, "block", "remove", "@ORG/*")
	if read(dir) != saved || read(path) == saved {
		t.Fatal("link publication")
	}
}

func TestBlockChangeReceipt(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	dir := home + "/.config/safe/run"
	file := dir + "/blocked.json"
	input := home + "/input file"
	change := func(want int, status string, words ...string) {
		t.Helper()
		var out, diag strings.Builder
		in := strings.NewReader("caller")
		args := append([]string{"run-change", "block", words[0], "non-tty", "90"}, words[1:]...)
		reply := ""
		if want == 0 {
			reply = "run-change/1\x00block\x00" + words[0] + "\x00" + status + "\x00end\x00"
		}
		if rc := run(args, in, &out, &diag); rc != want || out.String() != reply || in.Len() != 6 {
			t.Fatalf("%q: %d %q %q", words, rc, out.String(), diag.String())
		}
	}
	change(0, "1", "add", "p")
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("unexpected initialization", err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(path, raw string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func() string {
		t.Helper()
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	write(file, `{"packages":{"Legacy!":{},"peer":{}}}`)
	change(0, "0", "add", "@ORG/*")
	change(0, "0", "remove", "Legacy!")
	write(input, "Foo\nbad name\n")
	change(0, "0", "import", input)
	saved := read()
	if strings.Contains(saved, "Legacy!") || !strings.Contains(saved, `"@org/*"`) || !strings.Contains(saved, `"foo"`) || !strings.Contains(saved, `"peer"`) {
		t.Fatal(saved)
	}
	for _, op := range []string{"add", "remove", "import"} {
		change(2, "", op)
		change(2, "", op, "")
		change(2, "", op, "peer", "extra")
	}
	change(2, "", "update", "peer")
	write(input, `{"packages":{"p":{},"p":{}}}`)
	change(0, "1", "import", input)
	change(0, "1", "add", "bad name")
	if read() != saved {
		t.Fatal("failed request changed blocklist")
	}
}

func TestBlockInput(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	// Invalid config prevents any download, even for an explicit scheme.
	if err := os.WriteFile("config.json", []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"example.org/list", "dir/file://missing", "1abc://list", "https:/list"} {
		if _, err := blockInput(dir, source); err == nil || !strings.Contains(err.Error(), "regular local file") {
			t.Fatal(source, err)
		}
	}
	const source = "A+1.b-c://host/list"
	if _, err := blockInput(dir, source); err == nil || !strings.Contains(err.Error(), "download failed") {
		t.Fatal(err)
	}
	if err := os.MkdirAll("A+1.b-c:/host", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target", source); err != nil {
		t.Fatal(err)
	}
	if _, err := blockInput(dir, source); err == nil || !strings.Contains(err.Error(), "regular local file") {
		t.Fatal("dangling link", err)
	}
	if err := os.WriteFile(source, []byte("local"), 0600); err != nil {
		t.Fatal(err)
	}
	if body, err := blockInput(dir, source); err != nil || string(body) != "local" {
		t.Fatal(string(body), err)
	}
}
