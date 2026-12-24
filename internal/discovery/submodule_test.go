package discovery

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// repositories builds, with Git itself, a project main with the submodules sub
// (which has one of its own, libs/b) and `deps/we ird"x`, a linked worktree wt
// of it, and bwt, a worktree of a bare clone.
func repositories(t *testing.T) (string, func(dir string, args ...string)) {
	t.Helper()
	bin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	top, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command(bin, append([]string{"-C", filepath.Join(top, dir), "-c", "protocol.file.allow=always", "-c", "init.defaultBranch=main"}, args...)...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + top, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %q in %s: %v\n%s", args, dir, err, out)
		}
	}
	for _, name := range []string{"b", "mid", "main"} {
		put(t, top, name+"/go.sum", "")
		git(name, "init", "-q")
		git(name, "add", ".")
		git(name, "commit", "-qm", "files")
	}
	git("mid", "submodule", "--quiet", "add", top+"/b", "libs/b")
	git("mid", "commit", "-qm", "submodule")
	git("main", "submodule", "--quiet", "add", top+"/mid", "sub")
	git("main", "submodule", "--quiet", "add", top+"/mid", `deps/we ird"x`)
	git("main", "commit", "-qm", "submodules")
	git("", "clone", "-q", "--bare", "main", "bare.git")
	git("main", "worktree", "add", "-q", top+"/wt")
	git("bare.git", "worktree", "add", "-q", top+"/bwt", "main")
	for _, dir := range []string{"main", "wt", "bwt"} {
		git(dir, "submodule", "--quiet", "update", "--init", "--recursive")
	}
	return top, git
}

var submodulePaths = []string{"sub", "sub/libs/b", `deps/we ird"x`, `deps/we ird"x/libs/b`}

func kept(extra ...string) []string {
	want := []string{"go.sum"}
	for _, dir := range append(submodulePaths, extra...) {
		want = append(want, dir+"/go.sum")
	}
	return want
}

func TestRealSubmodules(t *testing.T) {
	top, git := repositories(t)
	// A sparse submodule keeps core.worktree in config.worktree.
	git("wt/sub", "sparse-checkout", "init", "--cone")
	for _, target := range []string{"main", "wt", "bwt"} {
		t.Run(target, func(t *testing.T) {
			base := filepath.Join(top, target)
			check(t, base, inventory(t, base, Options{}).Nested)
			git(target, "clone", "-q", top+"/b", "clone")
			git(target, "worktree", "add", "-q", "-b", target+"-copy", base+"/.task/copy")
			git(target+"/.task/copy", "submodule", "--quiet", "update", "--init")
			git(target+"/sub", "worktree", "add", "-q", "-b", target+"-sub", base+"/.task/sub-copy")
			// A nested directory chooses its own .git file, and nothing else.
			module, err := filepath.EvalSymlinks(from(base+"/sub", gitfile(base+"/sub")))
			if err != nil {
				t.Fatal(err)
			}
			put(t, base, "rogue/store/.git/modules/x/config", "[core]\n\tworktree = "+base+"/rogue/own\n")
			for name, path := range map[string]string{
				"elsewhere": "/nowhere/.git/modules/x",
				"missing":   filepath.Dir(module) + "/missing",
				"sibling":   module,
				"above":     filepath.Dir(module) + "/../modules",
				"escape":    module + "/../../../rogue/store/.git/modules/x",
				"own":       "../store/.git/modules/x",
				"linked":    "/nowhere/.git/worktrees/" + target + "/modules/sub",
			} {
				put(t, base, "rogue/"+name+"/.git", "gitdir: "+path+"\n")
				put(t, base, "rogue/"+name+"/go.sum", "")
			}
			nested := []string{"clone", ".task/copy", ".task/sub-copy", "rogue/store", "rogue/elsewhere", "rogue/missing",
				"rogue/sibling", "rogue/above", "rogue/escape", "rogue/own", "rogue/linked"}
			for _, opts := range []Options{{}, {Source: true}, {FirstParty: true}} {
				v := inventory(t, base, opts)
				check(t, base, v.Lockfiles, kept()...)
				check(t, base, v.Nested, nested...)
			}
			check(t, base, inventory(t, base, Options{FirstParty: true}).Sources, append(kept(), ".gitmodules", "sub/.gitmodules", `deps/we ird"x/.gitmodules`)...)
			// The rule compares real paths: a link above the target changes nothing.
			alias := filepath.Join(t.TempDir(), "alias")
			if err := os.Symlink(top, alias); err != nil {
				t.Fatal(err)
			}
			check(t, filepath.Join(alias, target), inventory(t, filepath.Join(alias, target), Options{}).Nested, nested...)
		})
	}
}

// A staged or mounted worktree has lost its gitdir, or finds the one of the
// original on this machine. Its submodules are still submodules.
func TestSubmodulesOfRelocatedWorktree(t *testing.T) {
	top, git := repositories(t)
	git("wt", "clone", "-q", top+"/b", "clone")
	git("wt/sub", "worktree", "add", "-q", "-b", "sub-copy", top+"/wt/.task/sub-copy")
	put(t, top, "wt/rogue/.git", "gitdir: /nowhere/.git/modules/x\n")
	put(t, top, "wt/rogue/go.sum", "")
	for _, target := range []string{"wt", "main/sub"} {
		copied := filepath.Join(t.TempDir(), "deeper/tree")
		if err := os.CopyFS(copied, os.DirFS(filepath.Join(top, target))); err != nil {
			t.Fatal(err)
		}
		for _, state := range []string{"original present", "original gone"} {
			t.Run(target+", "+state, func(t *testing.T) {
				if state == "original gone" {
					if err := os.Rename(top+"/main", top+"/hidden"); err != nil {
						t.Fatal(err)
					}
					defer os.Rename(top+"/hidden", top+"/main")
				}
				v := inventory(t, copied, Options{})
				if target == "wt" {
					check(t, copied, v.Lockfiles, kept()...)
					check(t, copied, v.Nested, "clone", ".task/sub-copy", "rogue")
				} else {
					check(t, copied, v.Lockfiles, "go.sum", "libs/b/go.sum")
				}
			})
		}
	}
}

func TestRelocated(t *testing.T) {
	const wt = "/srv/main/.git/worktrees/wt"
	for _, tc := range []struct {
		own, super string
		want       bool
	}{
		{"../../main/.git/worktrees/wt/modules/sub", wt, true},
		{"../../../../main/.git/worktrees/wt/modules/a/b", wt + "/", true},
		{"../../../.git/worktrees/wt/modules/sub", wt, true},
		{wt + "/modules/sub", wt, true},
		{"../../../main/.git/worktrees/wt/modules/a/modules/b", "../../main/.git/worktrees/wt/modules/a", true},
		{"../../repo.git/modules/sub", "/srv/repo.git", true},
		{"/other" + wt + "/modules/sub", wt, false},
		{"../../main/.git/worktrees/other/modules/sub", wt, false},
		{"../../main/.git/modules/sub", wt, false},
		{"../../main/.git/worktrees/wt/modules/", wt, false},
		{"../../main/.git/worktrees/wt/modules/sub/worktrees/x", wt, false},
		{"../../main/.git/worktrees/wt/modules/sub/worktrees/x/modules/b", wt, true},
		{"../../main/.git/worktrees/wt", wt, false},
		{"/modules/x", "/", false},
	} {
		if got := relocated(tc.own, tc.super); got != tc.want {
			t.Errorf("%q in %q => %v", tc.own, tc.super, got)
		}
	}
}

func TestCoreWorktree(t *testing.T) {
	for config, want := range map[string]string{
		"": "", "[core]\n\tbare = false\n": "", "[other]\nworktree = x\n": "", "[core \"x\"]\nworktree = x\n": "",
		"[core]\n\tworktree = ../../../sub\n[remote \"origin\"]\n\tworktree = y\n":  "../../../sub",
		"[CORE]\r\n  WorkTree=../a b\r\n":                                           "../a b",
		"[core]\n\tworktree = ../we ird\\\"x\\\\y\\tz\n":                            "../we ird\"x\\y\tz",
		"[core]\n\tworktree = \"../a #;b \" ; note\n":                               "../a #;b ",
		"[core]\n\tworktree = ../a # note\n":                                        "../a",
		"[core]\n\tworktree = first\n[user]\n\tname = n\n[core]\n\tworktree = last": "last",
	} {
		if got := coreWorktree(config); got != want {
			t.Errorf("%q => %q, want %q", config, got, want)
		}
	}
}
