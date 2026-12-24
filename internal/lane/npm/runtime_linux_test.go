package npm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/lane"
)

// The pair the lane runs is the one the caller's npm would be, whatever the
// directories are named.
func TestTheRuntimeIsTheOneTheCallersNpmWouldBe(t *testing.T) {
	type tree struct {
		dir string
		t   *testing.T
	}
	program := func(tr tree, path, text string) {
		tr.t.Helper()
		write(tr.t, tr.dir+"/"+path, "#!/bin/sh\n"+text)
		if err := os.Chmod(tr.dir+"/"+path, 0o700); err != nil {
			tr.t.Fatal(err)
		}
	}
	link := func(tr tree, target, path string) {
		tr.t.Helper()
		os.MkdirAll(filepath.Dir(tr.dir+"/"+path), 0o700)
		if err := os.Symlink(target, tr.dir+"/"+path); err != nil {
			tr.t.Fatal(err)
		}
	}
	// installation is a Node the manager keeps: its launchers and npm's own
	// directory.
	installation := func(tr tree, dir, bin string) {
		program(tr, dir+"/"+bin+"/npm", "")
		program(tr, dir+"/"+bin+"/node", "")
		program(tr, dir+"/lib/node_modules/npm/bin/npm-cli.js", "")
	}
	// manager is mise on PATH behind its shims, with the npm it names.
	manager := func(tr tree, data, answer string) {
		program(tr, data+"/shims/npm", "# safe-gate-wrapper v1 tool=mise\nexit 99\n")
		write(tr.t, tr.dir+"/answer", tr.dir+"/"+answer+"\n")
		program(tr, "manager/mise", `[ "$*" = "which npm" ] && /bin/cat "`+tr.dir+`/answer"`+"\n")
	}
	for _, c := range []struct {
		name string
		lay  func(tree)
		path string
		// npm is the command, node and dir what lies beside it, all under the
		// tree; fault is what a refusal says.
		npm, node, dir, fault string
	}{
		{"npm's own file in a directory that ends with newlines", func(tr tree) {
			program(tr, "lib/node_modules/npm/bin/npm-cli.js", "")
			program(tr, "bin/node", "")
			program(tr, "bin\n\n/node", "")
			link(tr, "../lib/node_modules/npm/bin/npm-cli.js", "bin\n\n/npm")
		}, "@/bin\n\n", "bin\n\n/node lib/node_modules/npm/bin/npm-cli.js", "bin\n\n/node", "lib/node_modules/npm", ""},
		{"npm's own directory ends with a newline", func(tr tree) {
			program(tr, "lib/npm/bin/npm-cli.js", "")
			program(tr, "lib/npm\n/bin/npm-cli.js", "")
			program(tr, "bin/node", "")
			link(tr, "../lib/npm\n/bin/npm-cli.js", "bin/npm")
		}, "@/bin", "bin/node lib/npm\n/bin/npm-cli.js", "bin/node", "lib/npm\n", ""},
		{"a file that only looks like npm's own", func(tr tree) {
			program(tr, "lib/bin/npm-cli.js", "")
			program(tr, "lib/bin/npm-cli.js\n", "")
			program(tr, "bin/node", "")
			link(tr, "../lib/bin/npm-cli.js\n", "bin/npm")
		}, "@/bin", "", "", "", "neither a version manager's launcher nor npm's own CLI file"},
		{"an installation whose bin ends with a newline", func(tr tree) {
			installation(tr, "data/installs/node/1", "bin\n")
			program(tr, "data/installs/node/1/bin/node", "")
			program(tr, "data/installs/node/1/bin/npm", "")
			manager(tr, "data", "data/installs/node/1/bin\n/npm")
		}, "@/data/shims:@/manager", "data/installs/node/1/bin\n/npm", "data/installs/node/1/bin\n/node", "data/installs/node/1/lib/node_modules/npm", ""},
		{"the installation directory is a link", func(tr tree) {
			installation(tr, "store\n/node/1", "bin")
			link(tr, "../store\n", "data/installs")
			manager(tr, "data", "data/installs/node/1/bin/npm")
		}, "@/data/shims:@/manager", "store\n/node/1/bin/npm", "store\n/node/1/bin/node", "store\n/node/1/lib/node_modules/npm", ""},
		{"an answer that leaves the installation directory through a link", func(tr tree) {
			installation(tr, "data/installs/node/3", "bin")
			installation(tr, "out", "bin")
			os.Mkdir(tr.dir+"/out/sub", 0o700)
			link(tr, "../../../../out/sub", "data/installs/node/3/link")
			manager(tr, "data", "data/installs/node/3/link/../bin/npm")
		}, "@/data/shims:@/manager", "", "", "", "outside the manager's installation directory"},
		{"an answer that reaches another installation through a link", func(tr tree) {
			installation(tr, "data/installs/node/3", "bin")
			installation(tr, "data/installs/node/4", "bin")
			os.Mkdir(tr.dir+"/data/installs/node/4/sub", 0o700)
			link(tr, "../4/sub", "data/installs/node/3/link")
			manager(tr, "data", "data/installs/node/3/link/../bin/npm")
		}, "@/data/shims:@/manager", "data/installs/node/4/bin/npm", "data/installs/node/4/bin/node", "data/installs/node/4/lib/node_modules/npm", ""},
		{"nothing on PATH", func(tree) {}, "@/bin", "", "", "", errNoNpm.Error()},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			c.lay(tree{dir, t})
			_, r, _ := newCommand(t, "install", "PATH="+strings.ReplaceAll(c.path, "@", dir))
			rt := runtime{gate: r.Gate, child: lane.Limited(t.Context())}
			err = rt.resolve(dir)
			if c.fault != "" {
				if err == nil || !strings.Contains(err.Error(), c.fault) {
					t.Fatalf("%v, %q", err, rt.npm)
				}
				return
			}
			under := func(path string) string { return strings.ReplaceAll(path, dir+"/", "") }
			if err != nil || under(strings.Join(rt.npm, " ")) != c.npm || under(rt.node) != c.node || under(rt.dir) != c.dir {
				t.Fatalf("%v: npm %q node %q directory %q", err, rt.npm, rt.node, rt.dir)
			}
		})
	}
}
