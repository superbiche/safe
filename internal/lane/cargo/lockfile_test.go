//go:build linux

package cargo

import (
	"strings"
	"testing"
)

const sum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestTheCratesOfALockfile(t *testing.T) {
	lock, err := readLock([]byte(`version = 4
[[package]]
name = "own"
version = "0.1.0"
dependencies = ["serde 1.0.0", "forked"]

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "` + sum + `"
dependencies = ["itoa"]

[[package]]
name = "serde"
version = "0.9.0"
source = "sparse+https://index.crates.io/"
checksum = "` + sum + `"

[[package]]
name = "forked"
version = "2.0.0"
source = "git+https://example.test/forked?branch=main#0123456789abcdef0123456789abcdef01234567"
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []crate{
		{name: "serde", version: "1.0.0", source: cratesIO[0], hash: "sha256:" + sum, public: true, direct: true},
		{name: "serde", version: "0.9.0", source: cratesIO[1], hash: "sha256:" + sum, public: true},
		{name: "forked", version: "2.0.0", source: "git+https://example.test/forked", hash: "git:0123456789abcdef0123456789abcdef01234567", direct: true},
	}
	if len(lock.crates) != len(want) {
		t.Fatalf("%+v", lock.crates)
	}
	for i := range want {
		if lock.crates[i] != want[i] {
			t.Errorf("%+v, not %+v", lock.crates[i], want[i])
		}
	}
	if len(lock.find("for-ked")) != 0 || len(lock.find("serde")) != 2 {
		t.Error("find")
	}
}

func TestTheDigestsOfAnOldLockfile(t *testing.T) {
	lock, err := readLock([]byte(`[root]
name = "own"
version = "0.1.0"
dependencies = ["libc 0.2.0 (registry+https://github.com/rust-lang/crates.io-index)"]

[[package]]
name = "libc"
version = "0.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[metadata]
"checksum libc 0.2.0 (registry+https://github.com/rust-lang/crates.io-index)" = "` + sum + `"
`))
	if err != nil || len(lock.crates) != 1 || lock.crates[0].hash != "sha256:"+sum || !lock.crates[0].direct {
		t.Errorf("%+v %v", lock, err)
	}
}

func TestALockfileTheLaneCannotRead(t *testing.T) {
	entry := "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
	for what, text := range map[string]string{
		"a newer form": "version = 5\n", "no TOML": "<<<<<<< HEAD\n", "no name": "[[package]]\nversion = \"1.0.0\"\n",
		"a crate twice": entry + entry, "a list that is none": "package = 1\n",
	} {
		if _, err := readLock([]byte(text)); err == nil {
			t.Errorf("%s was read", what)
		}
	}
	if lock, err := readLock([]byte(entry)); err != nil || lock.crates[0].hash != "" {
		t.Errorf("a crate without a digest: %+v %v", lock, err)
	}
}

func TestWhereTheIndexHasACrate(t *testing.T) {
	for name, want := range map[string]string{"a": "/1/a", "ab": "/2/ab", "abc": "/3/a/abc", "Serde": "/se/rd/serde"} {
		if got := indexPath(name); got != want {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestTheIndexIsReadForTheVersionsAskedAbout(t *testing.T) {
	line := func(name, version string) string {
		return `{"name":"` + name + `","vers":"` + version + `","cksum":"` + sum + `","pubtime":"2020-01-01T00:00:00Z"}` + "\n"
	}
	var kept []record
	parse := index(func(found record) { kept = append(kept, found) }).Parse
	doc, err := parse(strings.NewReader(line("Serde", "1.0.0")+line("Serde", "1.1.0")), []string{"1.1.0"})
	if err != nil || doc.Name != "Serde" || !doc.Listed["1.1.0"] || doc.Listed["1.0.0"] || doc.Times["1.1.0"] == "" || len(kept) != 1 || kept[0].Digest != sum {
		t.Errorf("%+v %+v %v", doc, kept, err)
	}
	for what, text := range map[string]string{"two crates": line("a", "1.0.0") + line("b", "1.0.0"), "a version twice": line("a", "1.0.0") + line("a", "1.0.0"), "a page": "<html>"} {
		if _, err := parse(strings.NewReader(text), []string{"1.0.0"}); err == nil {
			t.Errorf("%s was read", what)
		}
	}
}

func TestAScanHearsOfPublicCratesOnly(t *testing.T) {
	const registry = "registry+https://corp.test/index"
	text := `[[package]]
name = "own"
version = "0.1.0"
dependencies = ["serde 1.0.0", "secret 1.0.0 (` + registry + `)", "forked"]
[[package]]
name = "serde"
version = "1.0.0"
source = "` + cratesIO[0] + `"
[[package]]
name = "secret"
version = "1.0.0"
source = "` + registry + `"
[[package]]
name = "forked"
version = "2.0.0"
source = "git+https://corp.test/forked#0123456789abcdef0123456789abcdef01234567"
[metadata]
"checksum serde 1.0.0 (` + cratesIO[0] + `)" = "` + sum + `"
"checksum secret 1.0.0 (` + registry + `)" = "` + sum + `"
`
	out, hidden := onlyPublic([]byte(text))
	if hidden != 2 || strings.Contains(string(out), "secret") || strings.Contains(string(out), "forked") || strings.Contains(string(out), "corp.test") {
		t.Errorf("%d hidden\n%s", hidden, out)
	}
	lock, err := readLock(out)
	if err != nil || len(lock.crates) != 1 || lock.crates[0].hash != "sha256:"+sum || !lock.crates[0].direct {
		t.Errorf("%+v %v\n%s", lock, err, out)
	}
	public := "version = 4\n[[package]]\nname = \"own\"\nversion = \"0.1.0\"\n"
	if out, hidden := onlyPublic([]byte(public)); hidden != 0 || string(out) != public {
		t.Errorf("%d %s", hidden, out)
	}
	if out, hidden := onlyPublic([]byte("nonsense")); hidden == 0 || out != nil {
		t.Errorf("an unreadable lockfile: %d %s", hidden, out)
	}
}
