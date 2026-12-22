package runconfig

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
)

func linkFixture(t *testing.T) (file, bin, path string) {
	t.Helper()
	bin = t.TempDir()
	path = t.TempDir() + "/test [1]"
	file = t.TempDir() + "/config.json"
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	putRunner(t, file, linkConfig)
	putRunner(t, bin+"/safe-run", "runner")
	for _, name := range []string{"npx", "bunx", "uvx", "pipx"} {
		putRunner(t, path+"/"+name, name)
	}
	return
}

const linkConfig = "{\"other\":12345678901234567890123,\"runners\":{\"extra\":true,\"pipx_real\":\"/retired/.volta/x\",\"npx-volta_real\":\"old\"}}"

func putRunner(t *testing.T, path, value string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), 0700); err != nil {
		t.Fatal(err)
	}
}
func wantFile(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil || string(data) != want {
		t.Fatalf("%s: %q, %v", path, data, err)
	}
}
func missingPath(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("expected absent %s: %v", path, err)
	}
}

func TestRestoreHandoffNotes(t *testing.T) {
	file, bin, path := linkFixture(t)
	if err := ChangeLinks(t.Context(), file, bin, path, "link", io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path + "/npx"); err != nil {
		t.Fatal(err)
	}
	putRunner(t, path+"/npx", "replacement")
	if err := os.Chmod(path, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(path, 0700)
	if syscall.Access(path, 2) == nil {
		t.Skip("privileged process can still write to read-only directory")
	}
	var notes strings.Builder
	err := ChangeLinks(t.Context(), file, bin, path, "unlink", &notes)
	if !errors.Is(err, ErrSystemDir) || notes.Len() != 0 {
		t.Fatal(err, notes.String())
	}
	targets, err := SystemLinkPlan(file, bin, path, "unlink", &notes)
	if err != nil || len(targets) != 2 || strings.Count(notes.String(), "skipping restore") != 1 {
		t.Fatal(targets, err, notes.String())
	}
}

func TestSystemLinkPlan(t *testing.T) {
	file, bin, path := linkFixture(t)
	t.Chdir(path)
	var notes strings.Builder
	plan := func(verb string) ([]LinkTarget, error) {
		return SystemLinkPlan(file, bin, ".:"+path, verb, &notes)
	}
	targets, err := plan("link")
	if err != nil || len(targets) != 3 || strings.Contains(notes.String(), "cleared stale Volta") {
		t.Fatal(targets, err, notes.String())
	}
	for i, k := range []string{"npx", "bunx", "uvx"} {
		if targets[i] != (LinkTarget{k, path + "/./" + k, false}) {
			t.Fatal(targets)
		}
		wantFile(t, path+"/"+k, k)
		missingPath(t, path+"/"+k+".original")
	}
	wantFile(t, file, linkConfig)
	missingPath(t, file+".lock")
	putRunner(t, path+"/uvx.original", "saved")
	if _, err := plan("link"); err == nil {
		t.Fatal("missed conflict")
	}
	targets, err = plan("link-force")
	if err != nil || len(targets) != 3 || !targets[2].Preserve {
		t.Fatal(targets, err)
	}
	if err := os.Chmod(path+"/uvx.original", 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := plan("link-force"); err == nil {
		t.Fatal("accepted unusable backup")
	}
	if err := os.Remove(path + "/uvx"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bin+"/safe-run", path+"/uvx"); err != nil {
		t.Fatal(err)
	}
	putRunner(t, file, `{"runners":{"uvx_real":"./uvx.original","npx_real":"./missing"}}`)
	targets, err = plan("unlink")
	if err != nil || len(targets) != 1 || targets[0] != (LinkTarget{"uvx", path + "/./uvx", false}) {
		t.Fatal(targets, err)
	}
	putRunner(t, file, `{"runners":{"uvx_real":"./uvx.original","bunx_real":"./uvx.original"}}`)
	if _, err := plan("unlink"); err == nil {
		t.Fatal("accepted another runner's backup")
	}
	wantFile(t, path+"/uvx.original", "saved")
	wantFile(t, path+"/uvx", "runner")
}
func TestLinkRoundTrip(t *testing.T) {
	file, bin, path := linkFixture(t)
	if err := os.Rename(path+"/npx", path+"/node-cli"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("node-cli", path+"/npx"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, bin+"/cfg"); err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"link", "link", "link-force", "unlink", "unlink"} {
		if err := ChangeLinks(t.Context(), bin+"/cfg", bin, path, verb, io.Discard); err != nil {
			t.Fatal(verb, err)
		}
		wantFile(t, file, linkConfig)
		cfg, err := Read(bin + "/cfg")
		if err != nil {
			t.Fatal(err)
		}
		s, err := os.Lstat(bin + "/cfg")
		if err != nil || s.Mode() != 0600 {
			t.Fatal(s, err)
		}
		runners := cfg["runners"].(map[string]any)
		if runners["npx-volta_real"] != "old" || runners["extra"] != true || runners["pipx_real"] != "/retired/.volta/x" {
			t.Fatal(cfg)
		}
		if raw, _ := os.ReadFile(bin + "/cfg"); !strings.Contains(string(raw), "12345678901234567890123") {
			t.Fatal(string(raw))
		}
		for _, k := range linkNames {
			p := path + "/" + k
			if verb == "unlink" {
				wantFile(t, p, k)
				missingPath(t, p+".original")
				if v, ok := runners[k+"_real"]; !ok || v != nil {
					t.Fatal(cfg)
				}
			} else {
				if !pointsTo(p, bin+"/safe-run") || runners[k+"_real"] != p+".original" {
					t.Fatal(p, cfg)
				}
				wantFile(t, p+".original", k)
			}
		}
		wantFile(t, path+"/pipx", "pipx")
		missingPath(t, path+"/pipx.original")
		for _, k := range []string{"safe-npx", "safe-bunx", "safe-uvx", "safe-pipx-run"} {
			if !pointsTo(bin+"/"+k, bin+"/safe-run") {
				t.Fatal(k)
			}
		}
	}
	if dest, err := os.Readlink(path + "/npx"); err != nil || dest != "node-cli" {
		t.Fatal(dest, err)
	}
}

func TestNoRunnerEdits(t *testing.T) {
	file, bin, _ := linkFixture(t)
	for _, verb := range []string{"link", "link-force", "unlink"} {
		var diag strings.Builder
		if err := ChangeLinks(t.Context(), file, bin, "", verb, &diag); err != nil || strings.Contains(diag.String(), "Volta") {
			t.Fatal(verb, err, diag.String())
		}
		wantFile(t, file, linkConfig)
	}
}

func TestLinkAliases(t *testing.T) {
	_, bin, _ := linkFixture(t)
	putRunner(t, bin+"/safe-npx", "prior")
	if err := os.Mkdir(bin+"/safe-uvx", 0700); err != nil {
		t.Fatal(err)
	}
	if err := LinkAliases(t.Context(), bin, io.Discard); err == nil {
		t.Fatal("accepted directory")
	}
	wantFile(t, bin+"/safe-npx", "prior")
	missingPath(t, bin+"/safe-bunx")
	missingPath(t, bin+"/safe-uvx/safe-run")
	if err := os.Remove(bin + "/safe-uvx"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := LinkAliases(ctx, bin, io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	wantFile(t, bin+"/safe-npx", "prior")
	for range 2 {
		if err := LinkAliases(t.Context(), bin, io.Discard); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"safe-npx", "safe-bunx", "safe-uvx", "safe-pipx-run"} {
			if !pointsTo(bin+"/"+k, bin+"/safe-run") {
				t.Fatal(k)
			}
		}
	}
	missingPath(t, bin+"/pipx")
}

func TestLinkRollback(t *testing.T) {
	file, bin, path := linkFixture(t)
	putRunner(t, path+"/bunx.original", "prior")
	putRunner(t, bin+"/safe-npx", "alias")
	if err := ChangeLinks(t.Context(), file, bin, path, "link", io.Discard); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatal(err)
	}
	missingPath(t, path+"/npx.original")
	if err := os.Mkdir(bin+"/safe-uvx", 0700); err != nil {
		t.Fatal(err)
	}
	if err := ChangeLinks(t.Context(), file, bin, path, "link-force", io.Discard); err == nil {
		t.Fatal("overwrote a directory")
	}
	for _, k := range linkNames {
		wantFile(t, path+"/"+k, k)
	}
	missingPath(t, path+"/npx.original")
	missingPath(t, path+"/uvx.original")
	missingPath(t, bin+"/safe-bunx")
	wantFile(t, path+"/bunx.original", "prior")
	wantFile(t, bin+"/safe-npx", "alias")
	wantFile(t, file, linkConfig)
	for _, dir := range []string{bin, path} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".safe-link.") {
				t.Fatal(e)
			}
		}
	}
}

func TestLinkPreflight(t *testing.T) {
	file, bin, path := linkFixture(t)
	system := t.TempDir()
	putRunner(t, system+"/uvx", "system")
	if err := os.Remove(path + "/uvx"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(system, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(system, 0700)
	if syscall.Access(system, 2) != nil {
		err := ChangeLinks(t.Context(), file, bin, path+":"+system, "link", io.Discard)
		if !errors.Is(err, ErrSystemDir) {
			t.Fatal(err)
		}
		wantFile(t, file, linkConfig)
		missingPath(t, path+"/npx.original")
		missingPath(t, bin+"/safe-npx")
	}
	if err := os.Symlink("missing", path+"/bunx.original"); err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"link", "link-force"} {
		if err := ChangeLinks(t.Context(), file, bin, path, verb, io.Discard); err == nil {
			t.Fatal("accepted dangling backup", verb)
		}
		wantFile(t, file, linkConfig)
		wantFile(t, path+"/bunx", "bunx")
		missingPath(t, path+"/npx.original")
	}
}

func TestLinkRefusals(t *testing.T) {
	file, bin, path := linkFixture(t)
	for _, lock := range []string{"symlink", "fifo"} {
		var err error
		if lock == "fifo" {
			err = syscall.Mkfifo(file+".lock", 0600)
		} else {
			err = os.Symlink(file, file+".lock")
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, verb := range []string{"link", "unlink"} {
			if err := ChangeLinks(t.Context(), file, bin, path, verb, io.Discard); err == nil {
				t.Fatal(verb, lock)
			}
		}
		if err := os.Remove(file + ".lock"); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := ChangeLinks(ctx, file, bin, path, "link", io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	wantFile(t, file, linkConfig)
	for _, bad := range []string{"{} {}", "{\"runners\":{},\"runners\":{}}", "{\"runners\":[]}", ""} {
		putRunner(t, file, bad)
		if err := ChangeLinks(t.Context(), file, bin, path, "link", io.Discard); err == nil {
			t.Fatal(bad)
		}
		wantFile(t, file, bad)
	}
	wantFile(t, path+"/npx", "npx")
	missingPath(t, path+"/npx.original")
}

type afterRestore struct{ do func() }

func (w afterRestore) Write(b []byte) (int, error) {
	if strings.Contains(string(b), "npx: restored") {
		w.do()
	}
	return len(b), nil
}

func TestUnlinkPartial(t *testing.T) {
	file, bin, path := linkFixture(t)
	if err := ChangeLinks(t.Context(), file, bin, path, "link", io.Discard); err != nil {
		t.Fatal(err)
	}
	w := afterRestore{func() {
		if err := os.Remove(path + "/bunx"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("pipx", path+"/bunx"); err != nil {
			t.Fatal(err)
		}
	}}
	if err := ChangeLinks(t.Context(), file, bin, path, "unlink", w); err == nil {
		t.Fatal("missed concurrent change")
	}
	cfg, err := Read(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range linkNames {
		got, err := cfg.Setting(k)
		if err != nil || (k == "npx") != (got == "") {
			t.Fatal(cfg, err)
		}
	}
	wantFile(t, path+"/npx", "npx")
	wantFile(t, path+"/bunx", "pipx")
	wantFile(t, path+"/bunx.original", "bunx")
	if err := ChangeLinks(t.Context(), file, bin, path, "unlink", io.Discard); err != nil {
		t.Fatal(err)
	}
	wantFile(t, path+"/uvx", "uvx")
	wantFile(t, path+"/bunx", "pipx")
	wantFile(t, path+"/bunx.original", "bunx")
}
