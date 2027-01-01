//go:build linux

package gate

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/host"
)

// A notice never changes what the command does: these cases all go on with
// status 0 and no audit. said is what the one line holds, "" for no line.
type noticeCase struct {
	line    string
	files   map[string]string
	environ []string
	said    string
}

// quiet is a PATH and a home that hold nothing of the machine of the test.
func (m *machine) quiet(environ ...string) []string {
	return append([]string{"PATH=" + m.root + "/tools:/usr/bin:/bin", "HOME=" + m.root + "/home", "PIP_CONFIG_FILE=" + os.DevNull}, environ...)
}

func notices(t *testing.T, cases []noticeCase) {
	for _, c := range cases {
		m := newMachine(t)
		for name, content := range c.files {
			if strings.HasPrefix(name, "tools/") {
				m.program(name, content)
				continue
			}
			m.file(name, strings.ReplaceAll(content, "@ROOT@", m.root))
		}
		environ := m.quiet()
		for _, entry := range c.environ {
			environ = append(environ, strings.ReplaceAll(entry, "@ROOT@", m.root))
		}
		tool, rest, _ := strings.Cut(c.line, " ")
		code, audited, scanned, _ := m.run(tool, rest, environ...)
		said := m.read("stderr")
		if code != 0 || len(audited) > 0 || scanned {
			t.Errorf("%s %v: %d, audited %q, scanned %v\n%s", c.line, c.environ, code, audited, scanned, said)
		}
		lines := strings.Count(said, "not audit-gated")
		if c.said == "" && said != "" || c.said != "" && (lines != 1 || !strings.Contains(said, c.said)) {
			t.Errorf("%s %v %v: said %q, want %q", c.line, c.files, c.environ, said, c.said)
		}
	}
}

// pnpmAt is a machine whose pnpm is of one release, in the project of a
// manifest.
func pnpmAt(version, manifest string, more ...string) map[string]string {
	files := map[string]string{
		"tools/pnpm": "#!/bin/sh\n", "pnpm/package.json": `{"name":"pnpm","version":"` + version + `"}`,
		"work/package.json": manifest,
	}
	for i := 0; i+1 < len(more); i += 2 {
		files[more[i]] = more[i+1]
	}
	return files
}

func TestPnpmSaysThatItFetchesTheReleaseTheProjectPins(t *testing.T) {
	t.Parallel()
	const pinned = `{"packageManager":"pnpm@11.5.0+sha512.abc"}`
	const said = "pins pnpm@11.5.0 (packageManager)"
	engines := func(version, more string) string {
		return `{"devEngines":{"packageManager":{"name":"pnpm","version":"` + version + `"` + more + `}}}`
	}
	lock := "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    packageManagerDependencies:\n      pnpm:\n        specifier: ^11.0.0\n        version: 11.5.0\n---\nlockfileVersion: '9.0'\n"
	notices(t, []noticeCase{
		{"pnpm run build", pnpmAt("12.1.0", pinned), nil, said},
		{"pnpm --version", pnpmAt("12.1.0", pinned), nil, said},
		{"pnpm run build", pnpmAt("10.20.0", pinned), nil, said},
		{"pnpm ls", pnpmAt("12.1.0", engines("11.5.0", "")), nil, "pnpm@11.5.0 (devEngines)"},
		{"pnpm ls", pnpmAt("11.0.0", engines("11.5.0", `,"onFail":"download"`)), nil, "pnpm@11.5.0 (devEngines)"},
		{"pnpm ls", pnpmAt("12.1.0", engines("^11.0.0", "")), nil, "pnpm@^11.0.0 (devEngines)"},
		{"pnpm ls", pnpmAt("12.1.0", engines("^11.0.0", ""), "work/pnpm-lock.yaml", lock), nil, "pnpm@11.5.0 (devEngines)"},
		{"pnpm -C sub ls", pnpmAt("12.1.0", `{}`, "work/sub/package.json", pinned), nil, said},
		{"pnpm -C sub ls", pnpmAt("12.1.0", pinned, "work/pnpm-workspace.yaml", "packages: [sub]\n", "work/sub/package.json", `{}`), nil, said},

		// It is here already, or is the one that runs.
		{"pnpm run build", pnpmAt("11.5.0", pinned), nil, ""},
		{"pnpm run build", pnpmAt("10.20.0", pinned, "home/.local/share/pnpm/.tools/pnpm/11.5.0/x", ""), nil, ""},
		{"pnpm run build", pnpmAt("12.1.0", pinned, "kept/store/v11/links/@pnpm/exe/11.5.0/h/x", ""), []string{"PNPM_HOME=@ROOT@/kept"}, ""},
		{"pnpm ls", pnpmAt("12.1.0", engines("^12.0.0", "")), nil, ""},

		// pnpm is told not to, or does not do it.
		{"pnpm run build", pnpmAt("12.1.0", pinned), []string{"COREPACK_ROOT=/c"}, ""},
		{"pnpm --pm-on-fail=ignore run build", pnpmAt("12.1.0", pinned), nil, ""},
		{"pnpm run build", pnpmAt("12.1.0", pinned, "work/pnpm-workspace.yaml", "pmOnFail: warn\n"), nil, ""},
		{"pnpm run build", pnpmAt("10.20.0", pinned, "work/.npmrc", "manage-package-manager-versions=false\n"), nil, ""},
		{"pnpm run build", pnpmAt("10.20.0", pinned), []string{"npm_config_manage_package_manager_versions=false"}, ""},
		{"pnpm run build", pnpmAt("9.15.0", pinned), nil, ""},
		{"pnpm ls", pnpmAt("11.0.0", engines("11.5.0", "")), nil, ""},
		{"pnpm ls", pnpmAt("10.20.0", engines("11.5.0", "")), nil, ""},
		{"pnpm store path", pnpmAt("12.1.0", pinned), nil, ""},
		{"pnpm run build", pnpmAt("12.1.0", `{"packageManager":"yarn@4.5.0"}`), nil, ""},
		{"pnpm run build", pnpmAt("12.1.0", `{"packageManager":"pnpm@^11"}`), nil, ""},
		{"pnpm run build", pnpmAt("12.1.0", `{}`), nil, ""},
		{"pnpm run build", pnpmAt("12.1.0", `not json`), nil, ""},
	})
}

func TestPnpmStoreAddIsAudited(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ line, audited string }{
		{"pnpm store add a@1.0.0 @s/b@2.0.0", "a@1.0.0 @s/b@2.0.0"},
		{"pnpm store --store-dir s add a@1.0.0", "a@1.0.0"},
		{"pnpm store add --registry https://r.example a@1.0.0", "a@1.0.0"},
		{"pnpm -C sub store add -- a@1.0.0", "a@1.0.0"},
		{"pnpm store add", ""},
		{"pnpm store path", ""},
		{"pnpm store status", ""},
		{"pnpm store prune", ""},
	} {
		m := newMachine(t)
		tool, rest, _ := strings.Cut(c.line, " ")
		code, audited, scanned, _ := m.run(tool, rest, m.quiet()...)
		if code != 0 || scanned || strings.Join(audited, " ") != c.audited {
			t.Errorf("%s: %d %q %v\n%s", c.line, code, audited, scanned, m.read("stderr"))
		}
	}
}

func TestYarnPluginImportIsSaid(t *testing.T) {
	t.Parallel()
	notices(t, []noticeCase{
		{"yarn plugin import typescript", nil, nil, "plugin typescript outside the npm registry"},
		{"yarn plugin import @yarnpkg/plugin-version", nil, nil, "@yarnpkg/plugin-version"},
		{"yarn plugin import https://user:hunter2@h.example/p.js", nil, nil, "h.example/p.js"},
		{"yarn plugin import --no-checksum https://h.example/p.js", nil, nil, "h.example/p.js"},
		{"yarn workspace app plugin import typescript", nil, nil, "typescript"},
		{"yarn plugin import from sources typescript", nil, nil, "from sources"},
		{"yarn plugin import from sources --path /tmp/y typescript", nil, nil, "from sources"},

		{"yarn plugin import ./p.cjs", nil, nil, ""},
		{"yarn plugin import ../p.cjs", nil, nil, ""},
		{"yarn plugin import /opt/p.cjs", nil, nil, ""},
		{"yarn plugin import", nil, nil, ""},
		{"yarn plugin import --help", nil, nil, ""},
		{"yarn plugin runtime", nil, nil, ""},
		{"yarn plugin list", nil, nil, ""},
		{"yarn plugin remove typescript", nil, nil, ""},
	})
	m := newMachine(t)
	m.run("yarn", "plugin import https://user:hunter2@h.example/p.js?token=s3cret", m.quiet()...)
	if said := m.read("stderr"); strings.Contains(said, "hunter2") || strings.Contains(said, "s3cret") {
		t.Errorf("a credential is shown: %s", said)
	}
}

func TestSelfUpdatesAreSaid(t *testing.T) {
	t.Parallel()
	wrapped := map[string]string{"tools/uv": "#!/bin/sh\n"}
	notices(t, []noticeCase{
		{"uv self update", wrapped, nil, "uv self update"},
		{"uv --quiet self update 0.9.0", wrapped, nil, "uv self update"},
		{"uv self update --token x", wrapped, nil, "uv self update"},
		{"uv self update --dry-run", wrapped, nil, ""},
		{"uv self update --help", wrapped, nil, ""},
		{"uv self version", wrapped, nil, ""},
		{"uv self", wrapped, nil, ""},
		{"uv --offline self update", wrapped, nil, ""},
		{"uv self update", wrapped, []string{"UV_OFFLINE=1"}, ""},
		{"uv self update", wrapped, []string{"UV_OFFLINE=0"}, "uv self update"},

		{"composer self-update", nil, nil, "composer self-update"},
		{"composer selfupdate 2.8.0", nil, nil, "composer self-update"},
		{"composer self --preview", nil, nil, "composer self-update"},
		{"composer -n self-update --stable", nil, nil, "composer self-update"},
		{"composer self-update --rollback", nil, nil, ""},
		{"composer self-update -r", nil, nil, ""},
		{"composer self-update --update-keys", nil, nil, ""},
		{"composer self-update --set-channel-only", nil, nil, ""},
		{"composer self-update --help", nil, nil, ""},
		{"composer show", nil, nil, ""},
		{"composer search self", nil, nil, ""},

		{"bun upgrade", nil, nil, "bun upgrade"},
		{"bun upgrade --canary", nil, nil, "bun upgrade"},
		{"bun upgrade --help", nil, nil, ""},
		{"bun --version", nil, nil, ""},
	})
}

func TestBunSaysWhatItInstallsWhileAProgramRuns(t *testing.T) {
	t.Parallel()
	with := func(more ...string) map[string]string {
		files := map[string]string{
			"work/main.ts":  "import { z } from 'zod'\nimport './lib/a'\nimport fs from 'fs'\nimport { test } from 'bun:test'\nimport 'node:path'\n",
			"work/lib/a.ts": "const x = require(\"@s/pkg/deep\")\nexport * from '../main'\n",
			"work/local.ts": "import './lib/b'\nconsole.log(1)\n", "work/lib/b.ts": "export const b = 1\n",
		}
		for i := 0; i+1 < len(more); i += 2 {
			files[more[i]] = more[i+1]
		}
		return files
	}
	const both = "(zod, @s/pkg)"
	notices(t, []noticeCase{
		{"bun run main.ts", with(), nil, both},
		{"bun main.ts arg", with(), nil, both},
		{"bun ./main", with(), nil, both},
		{"bun run --cwd lib a.ts", with(), nil, "(@s/pkg, zod)"},
		{"bun -e import('zod')", with(), nil, "(zod)"},
		{"bun run main.ts", with("work/package.json", `{"scripts":{"build":"x"}}`), nil, both},
		// These fetch though a node_modules is there.
		{"bun --install=force main.ts", with("work/node_modules/x", ""), nil, both},
		{"bun -i main.ts", with("work/node_modules/x", ""), nil, both},
		{"bun main.ts", with("work/node_modules/x", "", "work/bunfig.toml", "[install]\nauto = \"fallback\"\n"), nil, both},

		{"bun main.ts", with("work/node_modules/x", ""), nil, ""},
		{"bun main.ts", with("node_modules/x", ""), nil, ""},
		{"bun local.ts", with(), nil, ""},
		{"bun --no-install main.ts", with(), nil, ""},
		{"bun run --no-install main.ts", with(), nil, ""},
		{"bun --install=disable main.ts", with(), nil, ""},
		{"bun main.ts", with("work/bunfig.toml", "[install]\nauto = \"disable\"\n"), nil, ""},
		{"bun main.ts", with("home/.bunfig.toml", "[install]\nauto = false\n"), nil, ""},
		{"bun run build", with("work/package.json", `{"scripts":{"build":"x"}}`), nil, ""},
		{"bun run main.ts", with("work/package.json", `{"scripts":{"main.ts":"x"}}`), nil, ""},
		{"bun run missing.ts", with(), nil, ""},
		{"bun run", with(), nil, ""},
		{"bun build main.ts", with(), nil, ""},
		{"bun --help", with(), nil, ""},
	})
}

func TestVpSaysThatItFetchesTheManagerItStarts(t *testing.T) {
	t.Parallel()
	project := func(manifest string, more ...string) map[string]string {
		files := map[string]string{"work/package.json": manifest}
		for i := 0; i+1 < len(more); i += 2 {
			files[more[i]] = more[i+1]
		}
		return files
	}
	const pinned = `{"packageManager":"pnpm@11.5.0+sha512.abc"}`
	notices(t, []noticeCase{
		{"vp run build", project(pinned), nil, "pnpm@11.5.0, which this project pins"},
		{"vp pm list", project(pinned), nil, "pnpm@11.5.0"},
		{"vp remove a", project(`{"packageManager":"bun@1.3.0"}`), nil, "bun@1.3.0"},
		{"vp why a", project(`{}`, "work/yarn.lock", ""), nil, "download yarn, the newest"},

		{"vp run build", project(pinned, "home/.vite-plus/package_manager/pnpm/11.5.0/pnpm/x", ""), nil, ""},
		{"vp run build", project(pinned, "v/package_manager/pnpm/.verified-v1/11.5.0/k/pnpm/x", ""), []string{"VP_HOME=@ROOT@/v"}, ""},
		{"vp run --help", project(pinned), nil, ""},
		{"vp --version", project(pinned), nil, ""},
		{"vp build", project(pinned), nil, ""},
		{"vp run build", project(`{"packageManager":"other@1.0.0"}`), nil, ""},
		{"vp run build", project(`{}`), nil, ""},
	})
}

func TestTheRequirementsOfPipsConfigurationAreGated(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		line, conf     string
		environ        []string
		audited, files string
	}{
		{"pip install a", "[global]\nrequirement = req.txt\n", nil, "a", "req.txt"},
		{"pip install a", "[install]\nrequirement =\n  req.txt\n  deps/dev.txt\n", nil, "a", "req.txt|deps/dev.txt"},
		{"pip3 install a", "[install]\nrequirement: req.txt\n", nil, "a", "req.txt"},
		{"pip install a", "[global]\nrequirement = req.txt\n[install]\nrequirement = deps/dev.txt\n", nil, "a", "deps/dev.txt"},
		{"pip install -r deps/dev.txt", "[install]\nrequirement = req.txt\n", nil, "", "req.txt|deps/dev.txt"},
		{"pip install a", "[install]\nrequirement = req.txt\n", []string{"PIP_REQUIREMENT=deps/dev.txt"}, "a", "deps/dev.txt"},

		// Nothing of these is for this command.
		{"pip install a", "[download]\nrequirement = req.txt\n", nil, "a", "-"},
		{"pip install a", "[install]\nrequirement =\n", nil, "a", "-"},
		{"pip install a", "[global]\nindex-url = https://u:hunter2@r.example/simple\n", nil, "a", "-"},
		{"pip install --isolated a", "[install]\nrequirement = req.txt\n", nil, "a", "-"},
		{"pip install a", "[install]\nrequirement = req.txt\n", []string{"PIP_CONFIG_FILE=/dev/null"}, "a", "-"},
		{"pip list", "[install]\nrequirement = req.txt\n", nil, "", "-"},
		{"uv pip install a", "[install]\nrequirement = req.txt\n", nil, "a", "-"},
	} {
		m := python(t)
		m.file("home/.config/pip/pip.conf", c.conf)
		environ := append([]string{"PATH=/usr/bin:/bin", "HOME=" + m.root + "/home", "XDG_CONFIG_DIRS=" + m.root + "/none"}, c.environ...)
		tool, rest, _ := strings.Cut(c.line, " ")
		code, audited, scanned, _ := m.run(tool, rest, environ...)
		want, files := c.files, m.scannedFiles()
		if want == "-" {
			want = ""
		}
		if code != 0 || strings.Join(audited, " ") != c.audited || files != want || scanned && want == "" {
			t.Errorf("%s with %q: %d %q files %q scanned %v\n%s", c.line, c.conf, code, audited, files, scanned, m.read("stderr"))
		}
		said := m.read("stderr")
		if strings.Contains(said, "hunter2") || strings.Contains(said, "configuration file sets") != (want != "" && len(c.environ) == 0) {
			t.Errorf("%s with %q: said %q", c.line, c.conf, said)
		}
	}
}

// The file PIP_CONFIG_FILE names stands in the place of the user's, and the
// one of the environment that pip is in counts.
func TestPipReadsItsConfigurationInOrder(t *testing.T) {
	t.Parallel()
	m := python(t)
	m.program("venv/bin/pip", "#!/bin/sh\n")
	m.file("home/.config/pip/pip.conf", "[install]\nrequirement = req.txt\n")
	home := []string{"PATH=" + m.root + "/venv/bin:/usr/bin:/bin", "HOME=" + m.root + "/home", "XDG_CONFIG_DIRS=" + m.root + "/none"}
	for _, step := range []struct{ file, content, environ, want string }{
		{"none", "", "", "req.txt"},
		{"venv/pip.conf", "[install]\nrequirement = deps/dev.txt\n", "", "deps/dev.txt"},
		{"named.conf", "[install]\nrequirement = sub/only.txt\n", "PIP_CONFIG_FILE=" + m.root + "/named.conf", "sub/only.txt"},
	} {
		m.file(step.file, step.content)
		m.run("pip", "install a", append(slices.Clone(home), step.environ)...)
		if files := m.scannedFiles(); files != step.want {
			t.Errorf("after %s: %q, want %q", step.file, files, step.want)
		}
	}
	m.file("venv/pip.conf", "[install]\nrequirement = https://u:hunter2@h.example/r.txt\n")
	code, audited, _, _ := m.run("pip", "install a", home...)
	if said := m.read("stderr"); code != host.Policy || len(audited) > 0 || strings.Contains(said, "hunter2") {
		t.Errorf("an address in the configuration: %d %q %s", code, audited, said)
	}
	if code, _, scanned, _ := m.run("pip", "install --help", home...); code != 0 || scanned {
		t.Errorf("help: %d %v\n%s", code, scanned, m.read("stderr"))
	}
}

func TestUvResolvesAScriptThroughTheGate(t *testing.T) {
	t.Parallel()
	const block = "# /// script\n# dependencies = ['a>=1', 'b==2.0']\n# ///\n"
	const lock = "version = 1\n[manifest]\nrequirements = [{ name = \"a\", specifier = \">=1\" }, { name = \"b\", specifier = \"==2.0\" }]\n" +
		"[[package]]\nname = \"a\"\nversion = \"1.4\"\n[[package]]\nname = \"b\"\nversion = \"2.0\"\n"
	const fresh, held = "a>=1 b@2.0", "a@1.4 b@2.0"
	for _, c := range []struct {
		line, script, lock string
		environ            []string
		audited            string
	}{
		{"uv lock --script t.py", block, "", nil, fresh},
		{"uv export --script=t.py", block, "", nil, fresh},
		{"uv tree --script t.py", block, "", nil, fresh},
		{"uv lock --check --script t.py", block, "", nil, fresh},
		{"uv --directory sub tree --script ../t.py", block, "", nil, fresh},
		{"uv tree --script ../t.py", block, "", []string{"UV_WORKING_DIR=sub"}, fresh},
		{"uv lock --script t.py -U", block, lock, nil, fresh},
		{"uv lock --script t.py --upgrade-package a", block, lock, nil, fresh},
		{"uv lock --script t.py --index https://r.example/simple", block, lock, nil, held},
		{"uv export --script t.py --frozen --no-frozen", block, lock, []string{"UV_FROZEN=1"}, ""},
		{"uv lock --script t.py", strings.Replace(block, "b==2.0", "b==2.1", 1), lock, nil, "a@1.4 b@2.1"},

		// Nothing is fetched.
		{"uv lock --script t.py", block, lock, nil, ""},
		{"uv tree --script t.py", block, lock, nil, ""},
		{"uv export --script t.py --frozen", block, "", nil, ""},
		{"uv tree --script t.py", block, "", []string{"UV_FROZEN=1"}, ""},
		{"uv lock --script t.py --check-exists", block, "", nil, ""},
		{"uv lock --script t.py --offline", block, "", nil, ""},
		{"uv lock --script t.py --help", block, "", nil, ""},
		{"uv lock --script t.py", "print()\n", "", nil, ""},
		{"uv tree", block, "", nil, ""},
	} {
		m := python(t)
		m.file("work/t.py", c.script)
		if c.lock != "" {
			m.file("work/t.py.lock", c.lock)
		}
		tool, rest, _ := strings.Cut(c.line, " ")
		code, audited, scanned, _ := m.run(tool, rest, m.quiet(c.environ...)...)
		if code != 0 || scanned || strings.Join(audited, " ") != c.audited {
			t.Errorf("%s %v: %d %q, want %q\n%s", c.line, c.environ, code, audited, c.audited, m.read("stderr"))
		}
	}
	m := python(t)
	code, _, _, _ := m.run("uv", "lock --script https://u:hunter2@h.example/t.py", m.quiet()...)
	if said := m.read("stderr"); code != host.Policy || strings.Contains(said, "hunter2") {
		t.Errorf("a script at an address: %d %s", code, said)
	}
}
