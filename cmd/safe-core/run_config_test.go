package main

import (
	"os"
	"strings"
	"testing"
)

func TestRunConfig(t *testing.T) {
	dir := t.TempDir()
	file := dir + "/config.json"
	for _, c := range []struct {
		args []string
		rc   int
		want string
	}{
		{nil, 2, ""},
		{[]string{"init", dir, "relative"}, 2, ""},
		{[]string{"setting", "relative", "npx"}, 2, ""},
		{[]string{"unknown", dir, "x"}, 2, ""},
		{[]string{"setting", file, "auto-export"}, 0, "setting|auto-export|true|end|"},
		{[]string{"init", dir, dir + "/data"}, 0, "init|ready|end|"},
		{[]string{"setting", file, "npx"}, 0, "setting|npx||end|"},
		{[]string{"limits", file, "2"}, 0, "limits|2|pids_limit|256|256|memory|2g|2g|cpus|2|2|ulimit_nofile|1024:1024|1024:1024|timeout_seconds|300|300|end|"},
		{[]string{"limits", file, "0"}, 2, ""},
		{[]string{"limits", file, "01"}, 2, ""},
		{[]string{"setting", file, "unrelated"}, 3, ""},
	} {
		var out strings.Builder
		rc := runConfig(c.args, nil, &out)
		if rc != c.rc || out.String() != strings.ReplaceAll(c.want, "|", "\x00") {
			t.Errorf("%v: %d %q", c.args, rc, out.String())
		}
	}
	if err := os.WriteFile(file, []byte(`{"follow":{"signing_key":"marker"},"runners":{"npx_real":"end"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if runConfig([]string{"setting", file, "npx"}, nil, &out) != 0 || out.String() != "setting\x00npx\x00end\x00end\x00" {
		t.Error("selector mismatch")
	}
}
