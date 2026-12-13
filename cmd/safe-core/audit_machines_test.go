package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditMachinesCLI(t *testing.T) {
	file := filepath.Join(t.TempDir(), "machines.json")
	if err := os.WriteFile(file, []byte(`{"machines":{"z":{"type":"local"},"a":{"type":"ssh","host":"test host","scan_root":"/a\nb"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		rc   int
		want string
	}{
		{[]string{"targets", file, "--all"}, 0, "machine\x00z\x00local\x00\x00\x00true\x00machine\x00a\x00ssh\x00test host\x00/a\nb\x00true\x00end\x00"},
		{[]string{"local", file}, 0, "z"},
		{[]string{"get", file, "raw", "host"}, 0, "raw"},
		{[]string{"counts", file}, 0, "2 1 1\n"},
		{[]string{"get", file, "a", "root"}, 0, "/a\nb"},
		{[]string{"targets", file, "--machine"}, 2, ""},
		{[]string{"targets", "relative"}, 2, ""},
		{[]string{"targets", filepath.Dir(file)}, 3, ""},
	} {
		var out strings.Builder
		if rc := auditMachines(tc.args, &out); rc != tc.rc || out.String() != tc.want {
			t.Error(tc, rc, out.String())
		}
	}
	var out strings.Builder
	if auditStrategy([]string{"ssh", "full", "start", "0"}, &out) != 0 || out.String() != "remote-ready" {
		t.Fatal(out.String())
	}
	for _, bad := range []string{"-1", "256", "x"} {
		if auditStrategy([]string{"ssh", "full", "start", bad}, &out) != 2 {
			t.Error(bad)
		}
	}
}

func TestAuditToolsCLI(t *testing.T) {
	file := filepath.Join(t.TempDir(), "tools.json")
	const data = `{"syft":"/tools/syft","grype":null}`
	for _, tc := range []struct {
		args  []string
		stdin string
		rc    int
		want  string
	}{
		{[]string{"missing", file, "x", "syft"}, "", 3, ""},
		{[]string{"ensure", file}, "", 0, ""},
		{[]string{"has", file, "x"}, "", 1, ""},
		{[]string{"missing", file, "x", "a", "b"}, "", 0, "missing|a b"},
		{[]string{"update", file, "x", "ssh"}, data, 0, "written"},
		{[]string{"update", file, "x", "ssh"}, data, 0, "current"},
		{[]string{"has", file, "x"}, "", 0, ""},
		{[]string{"probe"}, "grype\t/path", 3, ""},
		{[]string{"update", file, "x", "ssh"}, data + data, 3, ""},
		{[]string{"names", file}, "", 0, "syft"},
		{[]string{"path", file, "x", "syft"}, "", 0, "/tools/syft"},
		{[]string{"missing", file, "x", "syft"}, "", 0, "missing|"},
		{[]string{"missing", file, "x", "grype", "syft"}, "", 0, "missing|grype"},
	} {
		var out strings.Builder
		if rc := auditTools(tc.args, strings.NewReader(tc.stdin), &out); rc != tc.rc || out.String() != tc.want {
			t.Error(tc, rc, out.String())
		}
	}
}
