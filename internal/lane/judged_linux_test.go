package lane

import (
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestJudgedFindsTheSameContentAlone(t *testing.T) {
	j := Judged{t.TempDir() + "/judged", "scope"}
	if _, found := j.Find([]byte("a"), "/p"); found {
		t.Fatal("an empty store has a record")
	}
	if err := j.Keep([]byte("a"), "/p", []string{"one 1", "two 2"}); err != nil {
		t.Fatal(err)
	}
	for _, project := range []string{"/p", ""} {
		if notes, found := j.Find([]byte("a"), project); !found || !slices.Equal(notes, []string{"one 1", "two 2"}) {
			t.Errorf("%q: %v %v", project, notes, found)
		}
	}
	if _, found := j.Find([]byte("a"), "/other"); found {
		t.Error("the record of a project counts in another one")
	}
	if _, found := j.Find([]byte("b"), "/p"); found {
		t.Error("another content was judged")
	}
	if _, found := (Judged{j.dir, "other"}).Find([]byte("a"), "/p"); found {
		t.Error("the operator's rules changed")
	}
}

func TestJudgedDoesNotTrustADamagedRecord(t *testing.T) {
	j := Judged{t.TempDir() + "/judged", "scope"}
	name := j.file([]byte("a"), "/p")
	for what, damage := range map[string]func() error{
		"a part of one":       func() error { return os.WriteFile(name, []byte("one 1\n"), 0o600) },
		"one others can edit": func() error { return os.Chmod(name, 0o622) },
		"a link":              func() error { os.Rename(name, name+"x"); return os.Symlink(name+"x", name) },
	} {
		os.Remove(name)
		if err := j.Keep([]byte("a"), "/p", []string{"one 1"}); err != nil {
			t.Fatal(err)
		}
		if err := damage(); err != nil {
			t.Fatal(err)
		}
		if _, found := j.Find([]byte("a"), "/p"); found {
			t.Errorf("%s counts", what)
		}
	}
}

func TestJudgedForgetsTheOldest(t *testing.T) {
	j := Judged{t.TempDir() + "/judged", "scope"}
	if err := j.Keep([]byte("first"), "/p", nil); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	for _, project := range []string{"/p", ""} {
		os.Chtimes(j.file([]byte("first"), project), old, old)
	}
	for i := range judgedKeep {
		if err := os.WriteFile(j.dir+"/"+strconv.Itoa(i), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.Keep([]byte("last"), "/p", nil); err != nil {
		t.Fatal(err)
	}
	if _, found := j.Find([]byte("first"), "/p"); found {
		t.Error("the oldest record stays")
	}
	if _, found := j.Find([]byte("last"), "/p"); !found {
		t.Error("the newest one is gone")
	}
}
