package runprobe

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/roots"
)

func TestRunnerConstants(t *testing.T) {
	raw, err := os.ReadFile("../../bin/safe-run")
	if err != nil {
		t.Fatal(err)
	}
	sh := string(raw)
	if !strings.Contains(sh, "\nSAFE_RUN_VERSION=\""+Version+"\"\n") {
		t.Fatal("runner version drift")
	}
	keys := []string{"NODE_IMAGE_DEFAULT", "NODE_IMAGE_ALT", "BUN_IMAGE", "UV_IMAGE_DEFAULT", "UV_IMAGE_ALT", "PYTHON_IMAGE_DEFAULT", "PYTHON_IMAGE_ALT"}
	if len(keys) != len(images) {
		t.Fatal(images)
	}
	for i, k := range keys {
		if !strings.Contains(sh, "\n"+k+"=\""+images[i]+"\"\n") {
			t.Errorf("%s image drift", k)
		}
	}
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
}

func TestManager(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	real := dir + "/real"
	write(t, real+"/mise", "fake")
	write(t, "mise", "relative")
	for _, path := range []string{"", ":", ".:", "./:", "absent::", "absent:./:"} {
		lookup := path
		if path != "" {
			lookup += real
		}
		if state, p := manager(lookup); state != "relative" || p != "" {
			t.Errorf("%s got %s %q", lookup, state, p)
		}
	}
	marker := "# safe-gate-wrapper"
	for _, tc := range []struct {
		header string
		skip   bool
	}{
		{marker, true}, {"#!sh\n" + marker, true}, {"1\n2\n" + marker, false},
		{"\x00" + marker, false}, {strings.Repeat("x", 4096-len(marker)) + marker, true},
		{strings.Repeat("x", 4097-len(marker)) + marker, false},
	} {
		write(t, "mise", tc.header)
		state, p := manager(".:" + real)
		if tc.skip && (state != "mise" || p != real+"/mise") || !tc.skip && state != "relative" {
			t.Fatal(state, p)
		}
	}
	if err := os.Symlink(real, dir+"/alias"); err != nil {
		t.Fatal(err)
	}
	if state, p := manager(dir + "/alias/"); state != "mise" || p != dir+"/alias/mise" {
		t.Fatal(state, p)
	}
	if _, err := wrapper(dir); err == nil {
		t.Fatal("classified directory")
	}
}

func TestCollect(t *testing.T) {
	d := t.TempDir()
	r := roots.Roots{Home: d + "/root home", Cache: d + "/cache", Config: d + "/cfg"}
	sys, caller := d+"/system", d+"/caller"
	t.Setenv("CONTAINER_HOST", "other")
	t.Setenv("AMBIENT_MARKER", "private")
	write(t, sys+"/podman", `#!/bin/sh
[ "$PATH" = /usr/bin:/bin ] && [ -z "$CONTAINER_HOST$AMBIENT_MARKER" ] && [ "$LC_ALL" = C ] || exit 1
echo "$*" >>"$HOME/calls"
case "$*" in
 --version) echo 'podman test';;
 'image exists docker.io/oven/bun:'*) exit 0;;
 *) exit 1;;
esac
`)
	write(t, caller+"/podman", "#!/bin/sh\nexit 1\n")
	write(t, caller+"/mise", `#!/bin/sh
[ -z "$CONTAINER_HOST$AMBIENT_MARKER" ] || exit 1
echo "$*" >>"$HOME/calls"
case "$*" in
 "which bunx --tool=bun") echo "$HOME/link";;
 "which uvx --tool=uv") echo "$HOME/installs/bun/uvx";;
 *) exit 1;;
esac
`)
	for _, s := range []string{"linked", "installs/bun/bunx", "installs/bun/uvx", ".volta/old"} {
		write(t, r.Home+"/"+s, "#!/bin/sh\necho 'unexpected execution' >>\"$HOME/calls\"\n")
	}
	if err := os.Symlink(r.Home+"/installs/bun/bunx", r.Home+"/link"); err != nil {
		t.Fatal(err)
	}
	cfg := r.Config + "/run/config.json"
	write(t, cfg, fmt.Sprintf(`{"runners":{"npx_real":%q,"bunx_real":%q}}`, r.Home+"/linked", r.Home+"/.volta/old"))
	p, err := collect(r, sys, caller)
	if err != nil || p.Podman != "podman test" || len(p.Images) != 7 || len(p.Runners) != 3 {
		t.Fatal(p, err)
	}
	want := "--version\n"
	for i, image := range p.Images {
		want += "image exists " + images[i] + "\n"
		if image.Present != (i == 2) {
			t.Fatal(image)
		}
	}
	want += "which bunx --tool=bun\nwhich uvx --tool=uv\n"
	if calls, err := os.ReadFile(r.Home + "/calls"); err != nil || string(calls) != want {
		t.Fatalf("%s %v", calls, err)
	}
	if p.Runners[0].Source != "linked" || p.Runners[1].Source != "mise" || p.Runners[1].Path != r.Home+"/link" || p.Runners[2].Source != "missing" {
		t.Fatal(p.Runners)
	}
	write(t, cfg, "{}")
	p, err = collect(r, d+"/absent", d+"/absent")
	if err != nil || len(p.Images) != 0 || p.Runners[0].Source != "missing" {
		t.Fatal(p, err)
	}
	write(t, cfg, `{"runners":{"uvx_real":1}}`)
	if _, err := collect(r, sys, caller); err == nil {
		t.Fatal("malformed runners")
	}
	if calls, err := os.ReadFile(r.Home + "/calls"); err != nil || string(calls) != want {
		t.Fatal("started probes with broken config")
	}
}

func TestHostNPX(t *testing.T) {
	d := t.TempDir()
	t.Chdir(d)
	bin := d + "/installs/node/24/bin/npx"
	write(t, bin, "fixture")
	retired := d + "/.volta/bin/npx"
	write(t, retired, "executable legacy runner")
	write(t, d+"/wrapper/mise", "#!/bin/sh\n# safe-gate-wrapper v1 tool=mise\nexit 1\n")
	write(t, d+"/real/mise", "#!/bin/sh\nprintf '%s\\n' \"$ANSWER\"\n")
	write(t, d+"/mise", "fake")
	path := d + "/wrapper:" + d + "/real"
	if got, _ := HostNPX("", ":"+path, nil); got != "relative" {
		t.Fatal(got)
	}
	for _, tc := range []struct{ answer, want string }{
		{bin, "mise"}, {"installs/node/24/bin/npx", "missing"}, {d + "/mise", "missing"}, {bin + "\nignored", "missing"}, {strings.Repeat("x", 70000), "missing"},
	} {
		source, p := HostNPX(retired, path, []string{"ANSWER=" + tc.answer})
		if source != tc.want || (source == "mise" && p != bin) {
			t.Fatal(source, p)
		}
	}
}

func TestProbeRejectsPartialAnswers(t *testing.T) {
	d := t.TempDir()
	for _, script := range []string{"echo bad; exit 1", "printf 'a\\000b'", "printf 'a\\nb\\n'", "printf '%070000d' 1"} {
		write(t, d+"/probe", "#!/bin/sh\n"+script+"\n")
		if _, ok := probe([]string{"PATH=/usr/bin:/bin"}, d+"/probe"); ok {
			t.Fatal(script)
		}
	}
}
