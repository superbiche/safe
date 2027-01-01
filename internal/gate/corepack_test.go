//go:build linux

package gate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/host"
)

// withCorepack is a machine where corepack stands behind the managers' names,
// in the project of a package.json.
func withCorepack(t *testing.T, manifest string) *machine {
	m := newMachine(t)
	for _, name := range []string{"corepack", "pnpm", "pnpx", "yarn"} {
		m.program("node/lib/node_modules/corepack/dist/"+name+".js", "#!/bin/sh\n")
		os.MkdirAll(m.root+"/node/bin", 0o755)
		os.Symlink("../lib/node_modules/corepack/dist/"+name+".js", m.root+"/node/bin/"+name)
	}
	if manifest != "" {
		m.file("work/package.json", manifest)
	}
	return m
}

func (m *machine) corepack(line string, environ ...string) (code int, audited string, scanned bool) {
	m.Helper()
	tool, rest, _ := strings.Cut(line, " ")
	code, specs, scanned, _ := m.run(tool, rest, append([]string{"PATH=" + m.root + "/node/bin:/usr/bin:/bin", "HOME=" + m.root + "/home"}, environ...)...)
	return code, strings.Join(specs, " "), scanned
}

func TestTheManagerThatCorepackFetchesIsAudited(t *testing.T) {
	t.Parallel()
	const pnpm, yarn = `{"packageManager":"pnpm@9.1.0+sha512.abc"}`, `{"packageManager":"yarn@4.5.0"}`
	for _, c := range []struct{ line, manifest, audited string }{
		{"corepack pnpm add a", pnpm, "pnpm@9.1.0 a"},
		{"corepack pnpm@10 add a", pnpm, "pnpm@10 a"},
		{"corepack pnpm add a", "", "pnpm a"},
		{"corepack pnpx tool@1", yarn, "pnpm tool@1"},
		{"corepack yarn dlx tool@1", yarn, "@yarnpkg/cli-dist@4.5.0 tool@1"},
		{"corepack yarnpkg dlx tool@1", yarn, "@yarnpkg/cli-dist@4.5.0 tool@1"},
		{"corepack yarn@1.22.22 global add a", "", "yarn@1.22.22 a"},
		{"corepack yarn global add a", "", "yarn a"},
		// Another manager's project: corepack stops there, but not before a
		// command that needs no project.
		{"corepack pnpm run x", yarn, ""},
		{"corepack pnpm dlx tool", yarn, "pnpm tool"},

		{"corepack install", pnpm, "pnpm@9.1.0"},
		{"corepack install", "", ""},
		{"corepack install -g pnpm@9.2.0 yarn@stable", "", "pnpm@9.2.0 @yarnpkg/cli-dist"},
		{"corepack install -g corepack.tgz", "", ""},
		{"corepack prepare pnpm@9.2.0 --activate", yarn, "pnpm@9.2.0"},
		// -o takes no word after prepare, and one after pack.
		{"corepack prepare -o pnpm@9.2.0", "", "pnpm@9.2.0"},
		{"corepack pack -o out.tgz pnpm", "", "pnpm"},
		{"corepack use pnpm@9.2.0", yarn, "pnpm@9.2.0"},
		{"corepack up", pnpm, "pnpm@^9.0.0"},
		{"corepack enable", pnpm, ""},
		{"corepack cache clean", pnpm, ""},
		{"corepack --version", pnpm, ""},
		{"corepack", pnpm, ""},

		// Behind the manager's own name.
		{"pnpm add a", pnpm, "pnpm@9.1.0 a"},
		{"pnpm run build", pnpm, "pnpm@9.1.0"},
		{"pn add a", pnpm, "pnpm@9.1.0 a"},
		{"yarn --version", `{"devEngines":{"packageManager":{"name":"yarn","version":"^4"}}}`, "@yarnpkg/cli-dist@^4"},
	} {
		m := withCorepack(t, c.manifest)
		os.Symlink("pnpm", m.root+"/node/bin/pn")
		code, audited, _ := m.corepack(c.line)
		if code != 0 || audited != c.audited {
			t.Errorf("%s in %s: %d %q\n%s", c.line, c.manifest, code, audited, m.read("stderr"))
		}
	}
}

// corepack puts its pnpm and yarn beside the first corepack on PATH, over
// what is there. With a wrapper of corepack that would be safe's own.
func TestCorepackLeavesTheWrappersAlone(t *testing.T) {
	t.Parallel()
	m := withCorepack(t, "")
	m.program("bin/corepack", "#!/bin/sh\n# safe-gate-wrapper v1 tool=corepack\n")
	os.Symlink(m.root+"/bin", m.root+"/link")
	at := m.root + "/node/bin"
	for _, c := range []struct {
		line, runs string
		code       int
	}{
		{"enable", "enable --install-directory=" + at, 0},
		{"disable pnpm", "disable --install-directory=" + at + " pnpm", 0},
		{"enable --install-directory " + m.root + "/node pnpm", "enable --install-directory " + m.root + "/node pnpm", 0},
		{"enable --install-directory " + m.root + "/bin", "", host.Policy},
		{"disable --install-directory=" + m.root + "/link", "", host.Policy},
	} {
		g := newGate(m.root, "PATH="+m.root+"/bin:"+at)
		g.Host.Stderr, _ = os.Create(m.root + "/stderr")
		args := strings.Fields(c.line)
		g.Subcommand = args[0]
		args, code := g.corepackLinks(args)
		if code != c.code || code == 0 && strings.Join(args, " ") != c.runs {
			t.Errorf("%s: %d %q", c.line, code, args)
		}
	}
}

func TestCorepackChoosesAReleaseAsItDoes(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		why, audited string
		files        map[string]string
		environ      []string
	}{
		{"the release is here", "", map[string]string{"home/.cache/node/corepack/v1/pnpm/9.1.0/.corepack": "{}"}, nil},
		{"in its own home", "", map[string]string{"cp/v1/pnpm/9.1.0/.corepack": "{}"}, []string{"COREPACK_HOME=ROOT/cp"}},
		{"not in another one", "pnpm@9.1.0", map[string]string{"home/.cache/node/corepack/v1/pnpm/9.1.0/.corepack": "{}"}, []string{"COREPACK_HOME=ROOT/cp"}},
		{"the last used one, without the project", "pnpm@8.0.0", map[string]string{"home/.cache/node/corepack/lastKnownGood.json": `{"pnpm":"8.0.0+sha1.x"}`}, []string{"COREPACK_ENABLE_PROJECT_SPEC=0"}},
		{"the project's file says so", "pnpm", map[string]string{"work/.corepack.env": "# x\nexport COREPACK_ENABLE_PROJECT_SPEC='0'\n"}, nil},
		{"the environment outranks the file", "pnpm@9.1.0", map[string]string{"work/.corepack.env": "COREPACK_ENABLE_PROJECT_SPEC=0\n"}, []string{"COREPACK_ENABLE_PROJECT_SPEC=1"}},
		{"no file is read", "pnpm@9.1.0", map[string]string{"work/.corepack.env": "COREPACK_ENABLE_PROJECT_SPEC=0\n"}, []string{"COREPACK_ENV_FILE=0"}},
	} {
		m := withCorepack(t, `{"packageManager":"pnpm@9.1.0"}`)
		for name, content := range c.files {
			m.file(name, content)
		}
		for i := range c.environ {
			c.environ[i] = strings.ReplaceAll(c.environ[i], "ROOT", m.root)
		}
		if code, audited, _ := m.corepack("pnpm run build", c.environ...); code != 0 || audited != c.audited {
			t.Errorf("%s: %d %q %s", c.why, code, audited, m.read("stderr"))
		}
	}

	// The project's file can name another registry.
	m := withCorepack(t, `{"packageManager":"pnpm@9.1.0"}`)
	m.file("work/.corepack.env", "COREPACK_NPM_REGISTRY=https://r.example/\n")
	if m.corepack("pnpm run build"); !strings.Contains(m.read("calls"), "package-audit pnpm@9.1.0 --ecosystem npm") || !strings.Contains(m.read("calls"), "https://r.example") {
		t.Error(m.read("calls"))
	}
	// A package.json below that pins nothing does not hide the one that does.
	m = withCorepack(t, `{"packageManager":"pnpm@9.1.0"}`)
	m.file("work/package.json", `{"name":"x"}`)
	m.file("package.json", `{"packageManager":"pnpm@9.3.0"}`)
	if _, audited, _ := m.corepack("pnpm run build"); audited != "pnpm@9.3.0" {
		t.Error(audited)
	}
}

func TestCorepackRefusals(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ line, manifest, why string }{
		{"corepack tool@https://h.example/x.tgz run", "", "named by an address"},
		{"corepack pnpm@https://h.example/x.tgz run", "", "named by an address"},
		{"corepack use pnpm@https://h.example/x.tgz", "", "named by an address"},
		{"pnpm run build", `{"packageManager":"pnpm@https://h.example/x.tgz"}`, "named by an address"},
		{"corepack npx tool", "", "outside safe's sandbox"},
		{"corepack --unknown use pnpm", "", "unrecognized flag '--unknown'"},
		{"corepack use pnpm", "", "no routing table"},
	} {
		m := withCorepack(t, c.manifest)
		line := c.line
		if strings.Contains(c.why, "routing") {
			line = "corepack use npm"
		}
		code, _, _ := m.corepack(line)
		if said := m.read("stderr"); code != host.Policy || !strings.Contains(said, c.why) || strings.Count(said, "\n") != 1 {
			t.Errorf("%s: %d %s", line, code, said)
		}
	}
	// The project is installed after "use".
	m := withCorepack(t, `{}`)
	if code, _, scanned := m.corepack("corepack use pnpm@9.2.0"); code != 0 || !scanned {
		t.Error(code, m.read("calls"))
	}
	// A refused manager runs nothing.
	m = withCorepack(t, `{}`)
	m.program("bin/safe-audit", "#!/bin/sh\necho \"$*\" >>\"${0%/bin/*}/calls\"\nexit 20\n")
	if code, _, scanned := m.corepack("corepack use pnpm@9.2.0"); code != 104 || scanned {
		t.Error(code, m.read("calls"))
	}
}

// The version manager is asked which program runs only when one of its Nodes
// has corepack's, or when that tells whether pnpm fetches another release.
func TestCorepackBehindTheVersionManager(t *testing.T) {
	t.Parallel()
	m := withCorepack(t, `{"packageManager":"pnpm@9.1.0"}`)
	m.program("mise/mise", "#!/bin/sh\necho \"$*\" >>"+m.root+"/asked\necho "+m.root+"/data/installs/node/24/bin/pnpm\n")
	m.program("shims/pnpm", "#!/bin/sh\n# safe-gate-wrapper v1 tool=mise\n")
	environ := []string{"PATH=" + m.root + "/shims:" + m.root + "/mise:/usr/bin:/bin", "HOME=" + m.root, "MISE_DATA_DIR=" + m.root + "/data"}
	stays := append([]string{"npm_config_manage_package_manager_versions=false"}, environ...)
	if code, audited, _, _ := m.run("pnpm", "run build", stays...); code != 0 || len(audited) != 0 || m.read("asked") != "" {
		t.Error(code, audited, m.read("asked"), m.read("stderr"))
	}
	os.MkdirAll(m.root+"/data/installs/node/24/bin", 0o755)
	if err := os.Symlink(filepath.Join(m.root, "node/lib/node_modules/corepack/dist/pnpm.js"), m.root+"/data/installs/node/24/bin/pnpm"); err != nil {
		t.Fatal(err)
	}
	if code, audited, _, _ := m.run("pnpm", "run build", environ...); code != 0 || strings.Join(audited, " ") != "pnpm@9.1.0" || m.read("asked") != "which pnpm\n" {
		t.Error(code, audited, m.read("asked"), m.read("stderr"))
	}
}

// A second name starts the program that was typed, and is gated as the first.
func TestASecondNameOfAManager(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{"pn": "add a", "pnx": "a", "yarnpkg": "add a"} {
		m := newMachine(t)
		path := m.program("tools/"+name, "#!/bin/sh\n")
		code, audited, _, g := m.run(name, want, "PATH="+m.root+"/tools:/usr/bin:/bin")
		if code != 0 || strings.Join(audited, " ") != "a" {
			t.Errorf("%s: %d %q", name, code, audited)
		}
		if d, refusal := g.FindDelegate(g.Tool); refusal != nil || d.Path != path {
			t.Errorf("%s: %+v %+v", name, d, refusal)
		}
	}
	names := newGate(t.TempDir()).Names()
	for _, name := range words("pn pnx yarnpkg corepack pnpm vp vpx") {
		found := false
		for _, other := range names {
			found = found || other == name
		}
		if !found {
			t.Errorf("%s has no gate", name)
		}
	}
}
