package dispatch

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/gate"
)

func TestTomlStrings(t *testing.T) {
	for text, want := range map[string][]string{
		`[]`:                                nil,
		`["/a", "/b c"]`:                    {"/a", "/b c"},
		`['/a"b', "/a'b", "/\"\\\t\u00e9"]`: {`/a"b`, `/a'b`, "/\"\\\té"},
		`["/a, b", "]"]`:                    {"/a, b", "]"},
		"[\"\"\"\n/a\nb\"\"\"]":             {"/a\nb"},
		`['''/a'b''c''''']`:                 {`/a'b''c''`},
	} {
		if got, ok := tomlStrings(text); !ok || !slices.Equal(got, want) {
			t.Errorf("%s: %q %t, want %q", text, got, ok, want)
		}
	}
	for _, text := range []string{
		``, `[`, `/a`, `["/a"`, `["/a",]`, `["/a","/b"]`, `["/a" "/b"]`, `[1]`, `["/a\e"]`, `["\ud800"]`, `["/a\x41"]`, "[\"/a\nb\"]", "[\"/a\x1b\"]",
		`["/a\"]`, `["""/a""""""]`, `[["/a"]]`, "[\"/\xff\"]", `[, "/a"]`,
	} {
		if got, ok := tomlStrings(text); ok {
			t.Errorf("%q was read as %q", text, got)
		}
	}
}

func TestTrustOf(t *testing.T) {
	read := func(t *testing.T, answer string, environ ...string) (managerTrust, string) {
		h, _, _ := testHost(t)
		bin := h.Roots.Home + "/tools"
		program(t, bin+"/mise", `[ "$PWD" = / ] || exit 9
[ "$1 $2" = "settings get" ] || exit 8
case "$3" in `+answer+` esac`)
		h, _, _ = testHost(t, append([]string{"PATH=" + bin + ":/usr/bin"}, environ...)...)
		return trustOf(context.Background(), gate.New(h)), bin
	}
	const both = `yes) echo true ;; trusted_config_paths) echo '["/a", "/b"]' ;;`

	trust, bin := read(t, both, "MISE_YES=1")
	raw, _ := json.Marshal(trust)
	if want := `{"manager":"found","manager_path":"` + bin + `/mise","read":true,"reason":null,"yes":true,"yes_from":"MISE_YES",` +
		`"trusted_config_paths":[{"path":"/a","from":"settings"},{"path":"/b","from":"settings"}]}`; string(raw) != want {
		t.Errorf("got  %s\nwant %s", raw, want)
	}
	trust, _ = read(t, `yes) echo false ;; *) echo '[]' ;;`, "MISE_TRUSTED_CONFIG_PATHS=/x")
	if !trust.Read || *trust.Yes || trust.YesFrom != nil || trust.Trusted == nil || len(trust.Trusted) != 0 {
		t.Errorf("trusts nothing: %+v", trust)
	}
	for answer, why := range map[string]string{
		`yes) echo maybe ;;`:                              "neither true nor false",
		`yes) exit 3 ;;`:                                  "`mise settings get yes` failed (exit 3)",
		`yes) echo true ;; *) echo /a ;;`:                 "is not a list of strings",
		`yes) echo true ;; *) head -c 70000 /dev/zero ;;`: "is longer than 65536 bytes",
	} {
		trust, _ := read(t, answer)
		if trust.Manager != "found" || trust.Read || trust.Trusted != nil || !strings.Contains(*trust.Reason, why) {
			t.Errorf("%s: %+v", answer, trust)
		}
	}

	h, _, _ := testHost(t, "PATH=/nowhere")
	if trust := trustOf(context.Background(), gate.New(h)); trust.Manager != "absent" || !trust.valid() {
		t.Errorf("without a manager: %+v", trust)
	}
	// One that a relative entry finds is a file of the project: it is not started.
	dir := t.TempDir()
	program(t, dir+"/mise", "touch "+dir+"/started")
	t.Chdir(dir)
	h, _, _ = testHost(t, "PATH=:/nowhere")
	if trust := trustOf(context.Background(), gate.New(h)); trust.Manager != "relative" || !trust.valid() {
		t.Errorf("a relative entry: %+v", trust)
	}
	if _, err := os.Stat(dir + "/started"); err == nil {
		t.Error("the file of the project was started")
	}
}

// Doctor reads what its own readings print.
func TestDoctorReadings(t *testing.T) {
	h, stdout, _ := testHost(t, "PATH=/nowhere")
	if code := Doctor(gate.New(h), []string{trustProbe}); code != 0 {
		t.Fatal(code)
	}
	var trust managerTrust
	if err := json.Unmarshal([]byte(stdout()), &trust); err != nil || !trust.valid() {
		t.Errorf("%v %s", err, stdout())
	}
	h, stdout, _ = testHost(t, "PATH=/nowhere")
	scratch := t.TempDir()
	t.Setenv("TMPDIR", os.Getenv("TMPDIR")) // the reading sets it for its own process
	if code := Doctor(gate.New(h), []string{laneProbe, scratch}); code != 0 {
		t.Fatal(code)
	}
	var reading laneReadiness
	if err := json.Unmarshal([]byte(stdout()), &reading); err != nil || reading.State != "not_ready" || len(reading.Causes) == 0 {
		t.Errorf("%v %s", err, stdout())
	}
	if left, _ := os.ReadDir(scratch); len(left) != 0 {
		t.Errorf("left %v", left)
	}
}
