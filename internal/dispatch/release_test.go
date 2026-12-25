package dispatch

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/host"
)

func gitDo(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("/usr/bin/git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgSign=false", "-c", "tag.gpgSign=false"}, args...)...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/dev/null", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// followHost is an installation at 1.2.3 whose recorded checkout has that tag.
func followHost(t *testing.T) (h *host.Host, checkout string, stderr func() string) {
	t.Helper()
	h, _, stderr = testHost(t)
	checkout = t.TempDir()
	origin := t.TempDir()
	gitDo(t, origin, "init", "--quiet", "--bare", "--initial-branch=main")
	gitDo(t, checkout, "init", "--quiet", "--initial-branch=main")
	gitDo(t, checkout, "remote", "add", "origin", origin)
	gitDo(t, checkout, "commit", "--quiet", "--allow-empty", "-m", "one")
	gitDo(t, checkout, "tag", "v1.2.3")
	gitDo(t, checkout, "push", "--quiet", "origin", "main", "v1.2.3")
	record(t, h, `{"schema":"safe-release-follow/1","checkout":"`+checkout+`","install_flags":["--all"]}`)
	return h, checkout, stderr
}

func record(t *testing.T, h *host.Host, text string) {
	t.Helper()
	if err := os.WriteFile(h.Roots.Config+"/release-follow.json", []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFollowRecord(t *testing.T) {
	h, checkout, stderr := followHost(t)
	refused := func(reason string, args ...string) {
		t.Helper()
		before := len(stderr())
		if code := Follow(h, args); code != 1 || !strings.Contains(stderr()[before:], "safe: release follow refused — "+reason) {
			t.Errorf("%v: %d, %s", args, code, stderr()[before:])
		}
		if !strings.Contains(stderr()[before:], "\noperator override: (cd ") {
			t.Errorf("%v: no way out", args)
		}
	}
	if code := Follow(h, nil); code != 0 {
		t.Fatalf("%d %s", code, stderr())
	}
	refused("explicit checkout does not exist: /nowhere", "--checkout", "/nowhere")
	record(t, h, `{"checkout":"`+checkout+`","install_flags":["--home-dir=/x"]}`)
	refused("release-follow record is malformed")
	record(t, h, `{"checkout":"`+checkout+`/gone","install_flags":["--all"]}`)
	refused("checkout directory is missing: ")
	if code := Follow(h, []string{"--checkout", checkout}); code != 0 {
		t.Errorf("an explicit checkout replaces the recorded one: %s", stderr())
	}
	path := h.Roots.Config + "/release-follow.json"
	if err := os.Rename(path, path+".real"); err != nil {
		t.Fatal(err)
	}
	refused("release-follow checkout record is missing")
	if err := os.Symlink(path+".real", path); err != nil {
		t.Fatal(err)
	}
	refused("release-follow record is not a regular file")
	if status, _, _ := lastFollow(h, time.Now()); !strings.Contains(status, "refused") {
		t.Errorf("status %q", status)
	}
	h.Roots.Source = "dev-checkout"
	refused("this dispatcher is a development checkout's")
}

func TestFollowRefusesHistoryThatCanLie(t *testing.T) {
	h, checkout, stderr := followHost(t)
	linked := t.TempDir() + "/linked"
	gitDo(t, checkout, "worktree", "add", "--quiet", "--detach", linked)
	for _, dir := range []string{checkout, linked} {
		for name, reason := range map[string]string{"/.git/info/grafts": "checkout uses grafts", "/.git/shallow": "checkout is shallow"} {
			if err := os.WriteFile(checkout+name, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			before := len(stderr())
			if code := Follow(h, []string{"--dry-run", "--checkout", dir}); code != 1 || !strings.Contains(stderr()[before:], reason) {
				t.Errorf("%s with %s: %d %s", dir, name, code, stderr()[before:])
			}
			if err := os.Remove(checkout + name); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := os.Stat(h.Roots.Data + "/run/audit.log"); err == nil {
		t.Error("a dry run wrote the audit log")
	}
}

// A checkout can name programs of its own in many places of its configuration.
// None may start, before the signature is read and after it.
func TestFollowStartsNoProgramOfTheCheckout(t *testing.T) {
	h, checkout, stderr := followHost(t)
	ran := t.TempDir()
	program := func(name string) string {
		path := t.TempDir() + "/" + name
		if err := os.WriteFile(path, []byte("#!/bin/sh\n: >"+ran+"/"+name+"\ncat\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write := func(path, text string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	origin := gitDo(t, checkout, "config", "remote.origin.url")
	write(checkout+"/file", "one\n", 0o644)
	gitDo(t, checkout, "add", "file")
	gitDo(t, checkout, "commit", "--quiet", "-m", "two")
	gitDo(t, checkout, "push", "--quiet", "origin", "main")
	gitDo(t, checkout, "fetch", "--quiet", "origin")
	gitDo(t, checkout, "remote", "set-head", "origin", "main")
	other := t.TempDir()
	gitDo(t, other, "clone", "--quiet", origin, ".")
	write(other+"/file", "two\n", 0o644)
	gitDo(t, other, "commit", "--quiet", "-am", "three")
	gitDo(t, other, "tag", "v1.2.4")
	gitDo(t, other, "push", "--quiet", "origin", "main", "v1.2.4")

	for _, hook := range []string{"reference-transaction", "post-checkout", "post-index-change", "pre-auto-gc"} {
		write(checkout+"/.git/hooks/"+hook, "#!/bin/sh\n: >"+ran+"/hook-file\n", 0o755)
	}
	for key, value := range map[string]string{
		"core.fsmonitor": program("fsmonitor"), "core.sshCommand": program("ssh"), "core.askPass": program("askpass"), "credential.helper": program("credential"),
		"filter.x.y.clean": program("clean"), "filter.x.y.smudge": program("smudge"), "filter.z.process": program("process"),
		"hook.mine.command": program("configured-hook"), "gc.recentObjectsHook": program("gc"), "protocol.ext.allow": "always",
		"remote." + origin + ".uploadpack": program("upload-pack"),
	} {
		gitDo(t, checkout, "config", key, value)
	}
	for _, event := range []string{"reference-transaction", "post-checkout", "post-index-change"} {
		gitDo(t, checkout, "config", "--add", "hook.mine.event", event)
	}
	write(checkout+"/.git/info/attributes", "file filter=x.y\n", 0o644)
	nothingRan := func(when string) {
		t.Helper()
		entries, err := os.ReadDir(ran)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			t.Errorf("%s: %s ran", when, entry.Name())
			os.Remove(ran + "/" + entry.Name())
		}
	}

	if code := Follow(h, []string{"--dry-run"}); code != 1 || !strings.Contains(stderr(), "candidate tag v1.2.4 is not a directly signed annotated commit tag") {
		t.Errorf("%d %s", code, stderr())
	}
	nothingRan("before the signature")

	f := &follower{h: h, ctx: t.Context(), checkout: checkout}
	if _, err := f.checkCheckout(); err != nil {
		t.Fatal(err)
	}
	commit, err := f.commit("refs/tags/v1.2.4")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.unpack(commit, t.TempDir()); err != nil {
		t.Error(err)
	}
	f.advance(commit)
	if text, _ := os.ReadFile(checkout + "/file"); string(text) != "two\n" {
		t.Errorf("the checkout was not advanced: %q %s", text, stderr())
	}
	os.Chtimes(checkout+"/file", time.Now(), time.Now().Add(time.Hour)) // so that git reads the file again
	if changes, err := f.read("status", "--porcelain"); err != nil || changes != "" {
		t.Errorf("%q %v", changes, err)
	}
	nothingRan("after it")

	for _, address := range []string{"ext::" + program("ext") + " %S", "ssh://127.0.0.1:1/safe", "--upload-pack=" + program("option")} {
		if err := f.fetch(address); err == nil {
			t.Errorf("fetched from %s", address)
		}
	}
	nothingRan("other addresses")
}

func TestShellWord(t *testing.T) {
	for word, want := range map[string]string{"/a/b-c": "/a/b-c", "": "''", "a b": "'a b'", "it's": `'it'\''s'`, "$(x)": "'$(x)'"} {
		if got := shellWord(word); got != want {
			t.Errorf("%q gives %s", word, got)
		}
	}
}
