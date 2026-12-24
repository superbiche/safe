package roots

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func installed(t *testing.T, record string) string {
	t.Helper()
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "safe-gate-lib.sh"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if record != "" {
		if err := os.WriteFile(filepath.Join(d, "safe-roots"), []byte(strings.ReplaceAll(record, "@BIN@", d)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

const good = "schema=1\nhome=/h\nconfig=/h/.config/safe\ndata=/h/.local/share/safe\nbin=@BIN@\ncompletions=/h/c\ncache=/h/.cache/safe\nzshrc=/h/.zshrc\n"

func TestLoadInstalled(t *testing.T) {
	r, err := Load(installed(t, good))
	if err != nil || r.Config != "/h/.config/safe" || r.Source != "record" {
		t.Fatalf("got %+v, %v", r, err)
	}
}

func TestRefusals(t *testing.T) {
	cases := map[string]string{
		"missing":   "",
		"no schema": "home=/h\n",
		"relative":  strings.Replace(good, "home=/h", "home=h", 1),
		"unknown":   good + "extra=/x\n",
		"twice":     good + "home=/h\n",
		"not kv":    good + "junk\n",
		"short":     "schema=1\nhome=/h\n",
		"bin other": strings.Replace(good, "bin=@BIN@", "bin=/elsewhere", 1),
		"empty":     "# nothing\n",
	}
	for name, rec := range cases {
		dir := installed(t, rec)
		if name == "missing" {
			rec = ""
		}
		if _, err := Load(dir); !IsRefusal(err) {
			t.Errorf("%s: want a refusal, got %v", name, err)
		}
	}
}

func TestSymlinkRecordRefused(t *testing.T) {
	d := installed(t, "")
	target := filepath.Join(t.TempDir(), "real")
	os.WriteFile(target, []byte(strings.ReplaceAll(good, "@BIN@", d)), 0o644)
	os.Symlink(target, filepath.Join(d, "safe-roots"))
	if _, err := Load(d); !IsRefusal(err) {
		t.Fatalf("want a refusal, got %v", err)
	}
}

func TestBinResolvedThroughLink(t *testing.T) {
	d := installed(t, "")
	link := filepath.Join(t.TempDir(), "bin")
	os.Symlink(d, link)
	os.WriteFile(filepath.Join(d, "safe-roots"), []byte(strings.ReplaceAll(good, "@BIN@", link)), 0o644)
	if _, err := Load(d); err != nil {
		t.Fatalf("a bin directory that is a link is an ordinary machine: %v", err)
	}
}

func TestDevCheckoutDefault(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "bin"), 0o755)
	os.MkdirAll(filepath.Join(root, "lib"), 0o755)
	os.WriteFile(filepath.Join(root, "lib", "gate-lib.sh"), nil, 0o644)
	r, err := Load(filepath.Join(root, "bin"))
	if err != nil || r.Source != "dev-checkout" || !strings.HasSuffix(r.Config, ".safe-dev-roots/config") {
		t.Fatalf("got %+v, %v", r, err)
	}
	if _, serr := os.Stat(filepath.Join(root, ".safe-dev-roots")); serr == nil {
		t.Fatal("the reader created the directory")
	}
	// a record naming the checkout's own bin is refused
	os.WriteFile(filepath.Join(root, "bin", "safe-roots"), []byte(strings.ReplaceAll(good, "@BIN@", filepath.Join(root, "bin"))), 0o644)
	if _, err := Load(filepath.Join(root, "bin")); !IsRefusal(err) {
		t.Fatalf("want a refusal, got %v", err)
	}
}

func TestDiffering(t *testing.T) {
	home := t.TempDir()
	r := Defaults(home)
	if got := r.Differing(home); len(got) != 0 {
		t.Fatal(got)
	}
	r.Completions = filepath.Join(home, ZshCompletions)
	if got := r.Differing(home); len(got) != 0 {
		t.Fatal("the default of earlier releases is reported as a choice:", got)
	}
	r.Config, r.Completions = home+"/elsewhere", home+"/other"
	if got := r.Differing(home); len(got) != 2 || got[0] != "config" || got[1] != "completions" {
		t.Fatal(got)
	}
}
