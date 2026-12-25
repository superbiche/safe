package auditmachine

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestTargets(t *testing.T) {
	file := filepath.Join(t.TempDir(), "machines.json")
	ms, err := Load(file)
	if err != nil || ms.Local() != "local" {
		t.Fatal(ms, err)
	}
	if m, err := ms.Lookup("local"); err != nil || m.Kind != "local" {
		t.Fatal(m, err)
	}
	raw := `{"machines":{"z":{"type":"ssh","host":"server","scan_root":"/a b"},"work":{"type":"local"},"a":{"type":"local"},"x y":{"type":"ssh"},"a,z":{"type":"ssh"}}}`
	if err = os.WriteFile(file, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	ms, err = Load(file)
	if err != nil {
		t.Fatal(err)
	}
	if n, l, s := ms.Counts(); n != 5 || l != 2 || s != 3 {
		t.Fatal(n, l, s)
	}
	for _, tc := range []struct{ args, want []string }{
		{nil, []string{"work"}},
		{[]string{"--machine", ""}, []string{"work"}},
		{[]string{"--all", "--machine", "x"}, []string{"z", "work", "a", "x y", "a,z"}},
		{[]string{"--machine", "a", "--machine", "a,z,a,x y,"}, []string{"a", "z", "a", "x y"}},
		{[]string{"--one", "a,z"}, []string{"a,z"}},
	} {
		got, err := ms.Targets(tc.args)
		var names []string
		for _, m := range got {
			names = append(names, m.Name)
		}
		if err != nil || !reflect.DeepEqual(names, tc.want) {
			t.Errorf("%q: %v %v", tc.args, got, err)
		}
	}
	if m, err := ms.Lookup("z"); err != nil || m.Host != "server" || m.Root != "/a b" {
		t.Fatal(m, err)
	}
	for _, args := range [][]string{{"--machine"}, {"--machine", "a,,b"}, {"--one", "a\nb"}, {"--what"}} {
		if _, err := ms.Targets(args); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
}

func TestAnUnknownNameIsRefusedWithTheKnownOnes(t *testing.T) {
	file := filepath.Join(t.TempDir(), "machines.json")
	for _, tc := range []struct{ raw, want string }{
		{`{"machines":{"desk":{"type":"local"},"far":{"type":"ssh"}}}`, `unknown machine: "fra" (known: desk, far); add a machine to ` + file},
		{`{"machines":{"far":{"type":"ssh"}}}`, `unknown machine: "fra" (known: local, far); add a machine to ` + file},
	} {
		if err := os.WriteFile(file, []byte(tc.raw), 0600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"--machine", "far,fra"}, {"--one", "fra"}} {
			if got, err := Select(file, args); err == nil || err.Error() != tc.want || got != nil {
				t.Errorf("%q: %v %v", args, got, err)
			}
		}
	}
}

func TestMalformedMachineConfiguration(t *testing.T) {
	for _, raw := range []string{`{}`, `[]`, `{"machines":[]}`, `{"machines":{"a":{},"a":{}}}`, `{"machines":{"x":{"host":"a\u0000b"}}}`, `{"machines":{"x":{"type":5}}}`, `{"machines":{}}{}`, `{"machines":{"":{}}}`} {
		if _, err := parseMachines([]byte(raw)); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestStrategy(t *testing.T) {
	for _, mode := range []string{"source", "deps", "full"} {
		if step, err := Next("local", mode, "start", 0); step != "local-direct" || err != nil {
			t.Fatal(mode, step, err)
		}
		if mode != "full" {
			if step, err := Next("ssh", mode, "start", 0); step != "ssh-stage-local" || err != nil {
				t.Fatal(mode, step, err)
			}
		}
	}
	for _, tc := range []struct {
		from string
		rc   int
		want string
	}{
		{"start", 0, "remote-ready"},
		{"remote-ready", 0, "ssh-remote-direct"}, {"remote-ready", 1, "local-ready"},
		{"ssh-remote-direct", 0, "finish"}, {"ssh-remote-direct", 1, "local-ready"},
		{"local-ready", 0, "ssh-remote-tunneled"}, {"local-ready", 1, "ssh-stage-local"},
		{"ssh-remote-tunneled", 0, "finish"}, {"ssh-remote-tunneled", 1, "ssh-stage-local"},
	} {
		if got, err := Next("ssh", "full", tc.from, tc.rc); err != nil || got != tc.want {
			t.Error(tc, got, err)
		}
		if tc.from != "start" {
			for _, rc := range []int{130, 143, 255} {
				if got, err := Next("ssh", "full", tc.from, rc); got != "finish" || err != nil {
					t.Error(tc, got, err)
				}
			}
		}
	}
	for _, bad := range []string{"invalid", "local-direct", "finish", "start"} {
		if _, err := Next("ssh", "full", bad, 1); err == nil {
			t.Error(bad)
		}
	}
	for _, bad := range []struct {
		kind, mode, step string
		status           int
	}{{"local", "full", "remote-ready", 0}, {"ssh", "deps", "remote-ready", 0}, {"ftp", "deps", "start", 0}, {"ssh", "all", "start", 0}, {"ssh", "full", "start", 256}, {"ssh", "full", "other", 0}} {
		if step, err := Next(bad.kind, bad.mode, bad.step, bad.status); step != "" || err == nil {
			t.Error(bad, step, err)
		}
	}
}
