package npmgate

import (
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

var readingShape = regexp.MustCompile(`^(@|(-|[ABSNTY]+)(:[A-Za-z0-9_.,-]*)?)$`)

// The snapshot is consistent: every shorthand expands to known options, every
// variant is of a known name and has several readings of the known shape.
func TestSnapshotIsConsistent(t *testing.T) {
	tb := Shipped()
	for name, o := range tb.options {
		if !readingShape.MatchString(o.reading()) || o.absent {
			t.Errorf("option %s: reading %q", name, o.reading())
		}
	}
	for short, exp := range tb.shorts {
		for _, word := range exp {
			if !strings.HasPrefix(word, "--") {
				continue
			}
			key := strings.TrimPrefix(strings.TrimPrefix(word, "--"), "no-")
			if _, ok := tb.options[key]; !ok {
				t.Errorf("shorthand %s expands to the unknown option %s", short, word)
			}
		}
	}
	for name, readings := range tb.variantOptions {
		if _, ok := tb.options[name]; !ok {
			t.Errorf("variant %s: no such option", name)
		}
		if len(readings) < 2 {
			t.Errorf("variant %s: one reading", name)
		}
		for _, r := range readings {
			if !readingShape.MatchString(r) {
				t.Errorf("variant %s: reading %q", name, r)
			}
		}
	}
	for name := range tb.variantShorts {
		if _, ok := tb.shorts[name]; !ok {
			t.Errorf("variant shorthand %s: no such shorthand", name)
		}
	}
	if !contains(tb.References, "8.1.0") {
		t.Errorf("the references do not include 8.1.0: %v", tb.References)
	}
	if len(tb.variantOptions) < 40 {
		t.Errorf("only %d version-dependent options", len(tb.variantOptions))
	}
}

func contains(list []string, word string) bool {
	for _, w := range list {
		if w == word {
			return true
		}
	}
	return false
}

// While lib/gate-lib.sh exists, its tables and these are one snapshot.
func TestSnapshotMatchesTheBashTables(t *testing.T) {
	text, err := os.ReadFile("../../../lib/gate-lib.sh")
	if err != nil {
		t.Skip("lib/gate-lib.sh is gone")
	}
	array := func(name string) []string {
		start := strings.Index(string(text), "\n"+name+"=(\n")
		if start < 0 {
			t.Fatalf("%s not found", name)
		}
		body := string(text)[start+len(name)+4:]
		body = body[:strings.Index(body, "\n)\n")]
		var words []string
		for _, f := range regexp.MustCompile(`'[^']*'|\S+`).FindAllString(body, -1) {
			words = append(words, strings.Trim(f, "'"))
		}
		return words
	}
	tb := Shipped()
	got := map[string]string{}
	for _, w := range array("SAFE_GATE_NPM_OPTIONS") {
		k, v, _ := strings.Cut(w, "=")
		got[k] = strings.TrimSuffix(v, ":")
	}
	if len(got) != len(tb.options) {
		t.Errorf("%d options in the Bash, %d here", len(got), len(tb.options))
	}
	for k, v := range got {
		if tb.options[k].reading() != v {
			t.Errorf("option %s: Bash %q, here %q", k, v, tb.options[k].reading())
		}
	}
	shorts := array("SAFE_GATE_NPM_SHORTHANDS")
	if len(shorts) != len(tb.shorts) {
		t.Errorf("%d shorthands in the Bash, %d here", len(shorts), len(tb.shorts))
	}
	for _, w := range shorts {
		k, v, _ := strings.Cut(w, "=")
		if strings.Join(tb.shorts[k], " ") != v {
			t.Errorf("shorthand %s: Bash %q, here %q", k, v, tb.shorts[k])
		}
	}
	for _, w := range array("SAFE_GATE_NPM_VARIANT_OPTIONS") {
		k, v, _ := strings.Cut(w, "=")
		if strings.Join(tb.variantOptions[k], ";") != v {
			t.Errorf("variant %s: Bash %q, here %q", k, v, tb.variantOptions[k])
		}
	}
	var commands []string
	for _, w := range array("SAFE_GATE_NPM_COMMANDS") {
		commands = append(commands, w)
	}
	if strings.Join(commands, " ") != strings.Join(Commands, " ") {
		t.Errorf("commands differ from the Bash")
	}
	var aliases []string
	for _, a := range Aliases {
		aliases = append(aliases, a[0]+"="+a[1])
	}
	if strings.Join(array("SAFE_GATE_NPM_ALIASES"), " ") != strings.Join(aliases, " ") {
		t.Errorf("aliases differ from the Bash")
	}
}

// nopt's facts the front door exists for: the values it leaves loose, its
// positional arguments and global mode.
func TestParseReadsLikeNopt(t *testing.T) {
	for _, c := range []struct {
		loose  int
		remain string
		global bool
		args   string
	}{
		{1, "install evil", false, "--json=install evil"}, // Boolean: the value stays an argument
		{1, "install evil", false, "install --json=evil"},
		{0, "install evil", false, "--json=true install evil"}, // true/false are consumed
		{0, "install evil", false, "--json=false install evil"},
		{0, "install evil", false, "--registry=https://r/ install evil"}, // a url-typed option consumes it
		{0, "install evil", true, "-g install evil"},
		{1, "install evil", true, "-g=install evil"},      // a shorthand is the Boolean it expands to
		{1, "x install evil", true, "-gf=x install evil"}, // a cluster, the value left over
		{1, "evil install", false, "--no-json=evil install"},
		{1, "install evil", false, "install --jso=evil"},             // an abbreviated name
		{1, "install evil", true, "--tag=-g install evil"},           // a String option re-reads a value that looks like a flag
		{0, "install evil", false, "--location=global install evil"}, // the location never decides global mode
		{0, "install evil", false, "--frobnicate=x install evil"},    // an unknown name consumes it
		{0, "install --json=evil", false, "install -- --json=evil"},  // after the terminator nothing is an option
	} {
		r := Parse(strings.Fields(c.args))
		if len(r.Loose) != c.loose || strings.Join(r.Remain, " ") != c.remain || r.Global != c.global {
			t.Errorf("%s: loose %d, remain %q, global %t", c.args, len(r.Loose), r.Remain, r.Global)
		}
	}
	if !Parse([]string{"--location=global", "install", "evil"}).LocationGlobal {
		t.Error("--location=global is not seen as a global location")
	}
}

// The global mode of npm's reading: a cluster, a negated shorthand, an option
// that swallows a following -g.
func TestGlobalModeIsReadAsNpmReadsIt(t *testing.T) {
	for args, global := range map[string]bool{
		"-gf": true, "-fg": true, "--local=false": true, "--local false": true, "-g --no-global": false,
		"--cache -g": false, "--tag -g": true, "--registry -g": false, "--location=global": false, "-L global": false,
		"-g=false": false, "-g false": false, "-gD": true,
	} {
		vector := append(append([]string{"install"}, strings.Fields(args)...), "evilpkg")
		if got := Parse(vector).Global; got != global {
			t.Errorf("%s: global %t", args, got)
		}
	}
}

func TestScriptWidening(t *testing.T) {
	for args, widen := range map[string]string{
		"install --no-ignore-scripts x":             "--no-ignore-scripts",
		"install --ignore-scripts false x":          "--ignore-scripts false",
		"install --ignore-scripts=false x":          "--ignore-scripts",
		"install ---ignore-scr=false x":             "---ignore-scr",
		"install --allow-scripts=foo x":             "--allow-scripts",
		"install --dangerously-allow-all-scripts x": "--dangerously-allow-all-scripts",
		"install --ignore-scripts x":                "",
		"install --ignore-scripts=true x":           "",
		"install x -- --no-ignore-scripts":          "",
	} {
		r := Parse(strings.Fields(args))
		got := ""
		if len(r.ScriptWiden) > 0 {
			got = r.ScriptWiden[0]
		}
		if got != widen {
			t.Errorf("%s: widens %q, want %q", args, got, widen)
		}
	}
}

func refusal(args string) string {
	if r := FrontDoor(strings.Fields(args)); r != nil {
		return r.Line
	}
	return ""
}

func TestFrontDoorRefusesAValueNpmLeavesAsAnArgument(t *testing.T) {
	for _, args := range []string{
		"--json=install -g blockme", "--json=install blockme", "-g=install blockme", "install -g --json=blockme",
		"install --json=blockme", "install -g --force=blockme", "exec --json=blockme",
		"install --no-json=blockme", "install --no-frobnicate=blockme", "install --jso=blockme", "install -gf=blockme",
		"install -f=blockme", "install --tag=-g blockme", "install -Cq blockme", "install blockme -Cd", "install -Ls blockme",
		"install -wq blockme", "exec -Cq blockme", "exec --no-package=blockme cowsay", "exec cowsay --no-package=blockme",
		"install --no-registry=https://r.example/ okpkg", "--json=install exec blockme", "--json=install x blockme",
		"x --json=blockme", "exec --yes=blockme", "exec -y=blockme", "exec --package -- blockme",
	} {
		line := refusal(args)
		if !strings.HasPrefix(line, "safe: BLOCKED npm — ") || !strings.Contains(line, "to allow: write the option") ||
			!strings.HasSuffix(line, "details: safe explain") || strings.Contains(line, "blockme") {
			t.Errorf("%s: %q", args, line)
		}
	}
}

func TestFrontDoorLeavesWhatNpmReadsAsWritten(t *testing.T) {
	for _, args := range []string{
		"--json install -g blockme", "install --registry=https://registry.npmjs.org/ blockme", "install --json=true blockme",
		"install --json=false blockme", "--loglevel=error install blockme", "install --save-prefix=~ blockme",
		"install --global=true blockme", "install --tag=latest blockme", "install --omit=dev blockme",
		"install --browser=firefox blockme", "install --no-json blockme", "install -gD blockme", "install -gf blockme",
		"install -qg blockme", "install -dd blockme", "install -DE blockme", "view --frobnicate=x kept",
		"install blockme okpkg@1.0.0 -- --json=x", "exec --yes true blockme", "exec --quiet true",
		"install --filter blockme", "install --@scope:registry blockme", "install --install-strategy=nested blockme",
		"install --cpu=x64 blockme", "install --allow-git=none blockme", "install -g --min-release-age=7 blockme",
		"install --loglevel=info blockme", "install --no-install-links blockme", "install --init-private blockme",
		"run build --cpu x64", "install --cpu=x64 --os=linux --libc=glibc --allow-git=none blockme",
		"--no-color always install blockme",
	} {
		if line := refusal(args); line != "" {
			t.Errorf("%s: %q", args, line)
		}
	}
}

func TestFrontDoorReadsAnUnknownOptionBothWays(t *testing.T) {
	for args, want := range map[string]string{
		"install --frobnicate=blockme":       "is not one the gate knows",
		"--frobnicate=install blockme":       "is not one the gate knows",
		"exec --frobnicate=blockme":          "is not one the gate knows",
		"install --my-setting=1.2.3 blockme": "npm_config_my_setting=<value> npm",
		"install --fetch-retri=3 blockme":    "write --fetch-retries=<value>",
	} {
		if line := refusal(args); !strings.Contains(line, want) {
			t.Errorf("%s: %q", args, line)
		}
	}
}

func TestVersionDependentOptionsAreReadEveryWay(t *testing.T) {
	for _, args := range []string{
		"install --allow-git blockme", "install --min-release-age blockme", "install --cpu blockme", "install -g --allow-git blockme",
		"install --install-strategy blockme", "install --install-strategy nested blockme", "--cpu x64 install blockme",
		"exec --cpu blockme", "install --logs-dir /x blockme", "prune --os aix",
	} {
		if line := refusal(args); !strings.Contains(line, "read differently by the npm versions the gate vouches for") || strings.Contains(line, "blockme") {
			t.Errorf("%s: %q", args, line)
		}
	}
	for _, args := range []string{"install --allow-d blockme", "install --allow- blockme", "install --min-rel blockme"} {
		if line := refusal(args); !strings.Contains(line, "is an abbreviation that the npm versions the gate vouches for read differently") {
			t.Errorf("%s: %q", args, line)
		}
	}
	if line := refusal("install --cpu=x64 --os=linux --libc=glibc --allow-git=none --min-release-age=1 blockme"); !strings.Contains(line, "too many to read every way") {
		t.Errorf("five: %q", line)
	}
}

func hygiene(args string, class Class) string {
	vector := strings.Fields(args)
	if strings.Contains(args, "\x00") {
		vector = strings.Split(args, "\x00")
	}
	_, at, _ := Locate(vector)
	if r := Hygiene(vector, class, at); r != nil {
		return r.Line
	}
	return ""
}

func TestHygieneRefusesWhatExtractorsAndNpmReadDifferently(t *testing.T) {
	for _, c := range []struct {
		args  string
		class Class
	}{
		{"install\x00blockme\nokpkg", ClassInstall}, {"install\x00blockme\r", ClassInstall}, {"install\x00 blockme", ClassInstall},
		{"install\x00blockme ", ClassInstall}, {"install\x00--\x00 blockme", ClassInstall}, {"install -", ClassInstall},
		{"install blockme -", ClassInstall}, {"exec\x00cowsay\n", ClassExec}, {"exec\x00 cowsay", ClassExec},
		{"-- x -c cmd", ClassExec}, {"--cache -- x -c cmd", ClassExec}, {"-- install -D blockme", ClassInstall},
		{"install --location global blockme", ClassInstall}, {"install --location=global blockme", ClassInstall},
		{"-L global install blockme", ClassInstall}, {"install --no-location global blockme", ClassInstall},
		{"install --no-local-address 127.0.0.1", ClassInstall},
	} {
		if line := hygiene(c.args, c.class); !strings.Contains(line, "to allow:") {
			t.Errorf("%q: %q", c.args, line)
		}
	}
	for _, c := range []struct {
		args  string
		class Class
	}{
		{"install blockme okpkg", ClassInstall}, {"exec\x00cowsay\x00--\x00 padded \x00x", ClassExec},
		{"install -D blockme", ClassInstall}, {"install -g blockme", ClassInstall},
	} {
		if line := hygiene(c.args, c.class); line != "" {
			t.Errorf("%q: %q", c.args, line)
		}
	}
}

func TestLocate(t *testing.T) {
	for args, want := range map[string]string{
		"install blockme":               "install 1",
		"--no-color always install x":   "install 3",
		"--global false install x":      "install 3",
		"--fetch-retries 3 install x":   "install 3",
		"--fetch-retries=3 install x":   "install 2",
		"-- install x":                  "install 2",
		"--@scope:registry=r install x": "install 2",
		"-gD install x":                 "install 2",
		"":                              " 0",
	} {
		word, at, r := Locate(strings.Fields(args))
		if r != nil || word+" "+strconv.Itoa(at) != want {
			t.Errorf("%q: %q %d %v", args, word, at, r)
		}
	}
	for args, want := range map[string]string{
		"--my-setting install blockme":    "npm_config_my_setting=<value> npm",
		"--fetch-retri 3 install blockme": "write the full option name npm defines",
	} {
		_, _, r := Locate(strings.Fields(args))
		if r == nil || !strings.Contains(r.Line, want) {
			t.Errorf("%q: %v", args, r)
		}
	}
}

// Every command and alias of the snapshot is classified as the command it
// dereferences to, and camel case is read as npm reads it.
func TestClassifierRoutesEveryAlias(t *testing.T) {
	for _, c := range Commands {
		if got := SubcommandClass(c); got != TargetClass(c) {
			t.Errorf("%s: %q, want %q", c, got, TargetClass(c))
		}
	}
	for _, a := range Aliases {
		command, ok := deref(a[1])
		if !ok {
			t.Fatalf("%s: broken alias", a[0])
		}
		if got := SubcommandClass(a[0]); got != TargetClass(command) {
			t.Errorf("%s: %q, want %q", a[0], got, TargetClass(command))
		}
	}
	for word, want := range map[string]Class{
		"c": ClassConfig, "ci": ClassCI, "cleanInstall": ClassCI, "installTest": ClassInstallTest, "inst": ClassInstall,
		"instal": ClassInstall, "dedup": ClassDedupe, "pr": ClassDedupe, "exe": ClassExec, "reb": ClassScriptHold,
		"approveScripts": ClassScriptsPolicy, "view": ClassNone, "i": ClassInstall, "un": ClassScriptHold, "x": ClassExec,
	} {
		if got := SubcommandClass(word); got != want {
			t.Errorf("%s: %q, want %q", word, got, want)
		}
	}
	for word, want := range map[string]string{"i": "install", "cleanInstall": "ci", "add": "install", "instal": "install", "view": "", "c": "config"} {
		if got := Canonical(word); got != want {
			t.Errorf("canonical %s: %q, want %q", word, got, want)
		}
	}
}

func TestShowNameNeverShowsAValue(t *testing.T) {
	for arg, want := range map[string]string{
		"--json=secret": "--json", "--js\x01on=x": "--json", "--a b=x": "<option>", "--//host/:_authToken=t": "--//host/:_authToken",
	} {
		if got := ShowName(arg); got != want {
			t.Errorf("%q: %q, want %q", arg, got, want)
		}
	}
	names := Shipped().optionNames()
	if !sort.StringsAreSorted(names) {
		t.Error("option names are not sorted")
	}
}
