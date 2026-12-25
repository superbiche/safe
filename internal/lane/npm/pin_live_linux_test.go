package npm

import (
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// nodesVariable lists the Node installations whose npm is asked:
// <version of npm>=<directory>, separated by colons.
// tests/live/standing_pin_npm_oracle.sh finds them on the machine.
const nodesVariable = "SAFE_TEST_NPM_NODES"

// A pin counts for the directory npm would work on, so the lane asks npm. What
// the real ones answer, and that asking writes nothing.
func TestNpmSaysWhichDirectoryItWorksOn(t *testing.T) {
	nodes := os.Getenv(nodesVariable)
	if nodes == "" {
		t.Skip(nodesVariable + " names no Node installation")
	}
	for _, node := range strings.Split(nodes, ":") {
		version, dir, _ := strings.Cut(node, "=")
		t.Run(version, func(t *testing.T) { asksNpm(t, version, dir) })
	}
}

func asksNpm(t *testing.T, version, node string) {
	major, _, _ := strings.Cut(version, ".")
	work, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const plain, other, workspaces, member, global = "/plain", "/other", "/root", "/root/pkg", "/global"
	write(t, work+plain+"/package.json", `{"name":"p","version":"1.0.0"}`)
	write(t, work+other+"/package.json", `{"name":"o","version":"1.0.0"}`)
	write(t, work+workspaces+"/package.json", `{"name":"root","version":"1.0.0","workspaces":["pkg"]}`)
	write(t, work+member+"/package.json", `{"name":"pkg","version":"1.0.0"}`)
	// npm looks for the root of a workspace beyond the repository.
	write(t, work+member+"/.git/HEAD", "ref: refs/heads/main\n")
	// A project named lib in a global prefix: only the prefix tells its
	// directory from the global one.
	write(t, work+global+"/lib/package.json", `{"name":"lib","version":"1.0.0"}`)
	if err := os.MkdirAll(work+global+"/lib/node_modules", 0o700); err != nil {
		t.Fatal(err)
	}
	home := work + "/home"
	write(t, home+"/.npm/_logs/2020-01-01T00_00_00_000Z-debug-0.log", "an old log\n")
	write(t, home+"/.npm/_update-notifier-last-checked", "")
	write(t, home+"/.npm/_cacache/content-v2/entry", "an entry\n")

	// Nothing asks a registry. The one of the caller's configuration counts.
	registry, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer registry.Close()
	var asked atomic.Int32
	go func() {
		for {
			c, err := registry.Accept()
			if err != nil {
				return
			}
			asked.Add(1)
			c.Close()
		}
	}()

	const everywhere = "global=true\nprefix="
	onRoot, abbreviated, byLocation := workspaces, member, global
	if major == "8" {
		onRoot, byLocation = member, plain
	}
	if major == "12" {
		abbreviated = ""
	}
	for _, c := range []struct {
		name, in, line string
		env            []string
		// file is a configuration file and what it holds.
		file, text string
		// want is the directory npm works on, "" when npm fails.
		want string
	}{
		{name: "a plain project", in: plain, line: "install clean@2.0.0 --save-exact", want: plain},
		{name: "another prefix", in: plain, line: "install --prefix=" + work + other, want: other},
		{name: "another prefix before the command", in: plain, line: "--prefix=" + work + other + " install clean@2.0.0", want: other},
		{name: "a prefix of the environment moves only global commands", in: plain, line: "install", env: []string{"npm_config_prefix=" + work + global}, want: plain},
		{name: "global on the project's own prefix", in: plain, line: "install clean@2.0.0 -g --prefix=" + work + global, want: global},
		{name: "global in the environment", in: plain, line: "install", env: []string{"npm_config_global=true", "npm_config_prefix=" + work + global}, want: global},
		{name: "global in the environment, in capitals", in: plain, line: "install", env: []string{"NPM_CONFIG_GLOBAL=true", "npm_config_prefix=" + work + global}, want: global},
		{name: "global in the project's file", in: plain, line: "install", file: plain + "/.npmrc", text: everywhere + work + global, want: global},
		{name: "global in the user's file", in: plain, line: "install", file: "/home/.npmrc", text: everywhere + work + global, want: global},
		{name: "global in the global file", in: plain, line: "install", env: []string{"npm_config_globalconfig=" + work + "/npmrc"}, file: "/npmrc", text: everywhere + work + global, want: global},
		{name: "a global location in the project's file", in: plain, line: "install", file: plain + "/.npmrc", text: "location=global\nprefix=" + work + global, want: byLocation},
		{name: "every workspace of a project without any", in: plain, line: "install", file: plain + "/.npmrc", text: "workspaces=true"},
		{name: "the root of workspaces", in: workspaces, line: "install", want: workspaces},
		{name: "a member", in: member, line: "install", want: onRoot},
		{name: "a member as the prefix", in: member, line: "install --prefix=" + work + member, want: member},
		{name: "a member as the prefix, abbreviated", in: member, line: "install --prefi=" + work + member, want: abbreviated},
		{name: "a selection", in: workspaces, line: "install -w pkg"},
		{name: "a project named lib in the global prefix", in: global + "/lib", line: "install", env: []string{"npm_config_prefix=" + work + global}, want: global + "/lib"},
		{name: "the global directory from there", in: global + "/lib", line: "install -g", env: []string{"npm_config_prefix=" + work + global}, want: global},
		{name: "logs asked for, and a terminator", in: plain, line: "install clean@2.0.0 --logs-max=1 -- --extra", want: plain},
		{name: "a terminator of three dashes", in: plain, line: "install clean@2.0.0 --- --extra", want: plain},
		{name: "a last option without its value", in: plain, line: "install clean@2.0.0 --fetch-retries", want: plain},
		{name: "a cache and logs of the environment", in: plain, line: "install", env: []string{"npm_config_cache=" + work + "/cache", "npm_config_logs_dir=" + work + "/logs"}, want: plain},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.file != "" {
				write(t, work+c.file, c.text+"\n")
				defer os.Remove(work + c.file)
			}
			t.Chdir(work + c.in)
			before := files(t, work)
			cmd, r, _ := newCommand(t, c.line, append([]string{"HOME=" + home, "PATH=" + node + "/bin:/usr/bin:/bin",
				"npm_config_registry=http://" + registry.Addr().String() + "/"}, c.env...)...)
			got, want, answered := "", "", true
			for _, word := range []string{"prefix", "root"} {
				npm, finish, ok := cmd.whereCommand(r, word, t.TempDir())
				if !ok {
					t.Fatal("npm was not found")
				}
				line, err := npm.Output()
				finish()
				if got += string(line); err != nil {
					got, answered = "", false
					break
				}
			}
			switch {
			case c.want == global:
				want = work + global + "\n" + work + global + "/lib/node_modules\n"
			case c.want != "":
				want = work + c.want + "\n" + work + c.want + "/node_modules\n"
			}
			if got != want || answered != (c.want != "") {
				t.Errorf("npm %s: %q, want %q", c.line, got, want)
			}
			if after := files(t, work); after != before {
				t.Errorf("npm %s changed files:\n%s\nbefore:\n%s", c.line, after, before)
			}
		})
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("the questions reached a registry %d times", n)
	}
}

// files describes every file under a directory.
func files(t *testing.T, dir string) string {
	t.Helper()
	var all strings.Builder
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		fmt.Fprintf(&all, "%s %s %d %d\n", path, info.Mode(), info.Size(), info.ModTime().UnixNano())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return all.String()
}
