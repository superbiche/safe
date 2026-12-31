package sas

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/cidelta"
)

func TestMixedComposerLocksStayPartial(t *testing.T) {
	w := composerWatch()
	o := testOrigin()
	o.Packagist = func(context.Context, []string) ([]byte, error) { return []byte(composerBulletin), nil }
	snapshot, err := o.Collect(t.Context(), w)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv := testKey(t)
	raw, err := Sign(snapshot, w, priv, instant, allowed)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Verify(raw, pub, platform, instant, allowed)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	old, next := *snapshot.Results[0].Artifact, *snapshot.Results[1].Artifact
	old.Integrity, next.Integrity = "", ""
	const local = `{"name":"local/example","type":"library","version":"dev-main","dist":{"type":"path","url":"../lib","reference":"abc"}}`
	const meta = `{"name":"local/meta","type":"metapackage","version":"1.0.0"}`
	mixed := func(a Artifact) []byte {
		return bytes.Replace(lock(a), []byte(`"packages-dev":[]`), []byte(`"packages-dev":[`+local+","+meta+"]"), 1)
	}
	base, head := mixed(old), mixed(next)
	compare := func(before, after []byte, blocked LocalBlock) (ComposerSubset, error) {
		return v.CompareComposer(before, after, instant, "", blocked, root)
	}
	// A failure in the base must not hide a local block in the candidate.
	broken := bytes.Replace(lock(old), []byte(`"type":"zip"`), []byte(`"type":"path"`), 1)
	for _, invalid := range [][]byte{broken, []byte("{")} {
		b, err := compare(invalid, head, func(_, name string) (bool, error) { return name == "local/example", nil })
		if err == nil || !b.LocalBlock {
			t.Fatal("lost candidate block after base error", err)
		}
	}
	badBlocks, err := compare(base, head, func(_, name string) (bool, error) {
		if name == "acme/lib" {
			return false, errors.New("unavailable")
		}
		return name == "local/example", nil
	})
	if err == nil || err.Error() != "local_blocklist_unreadable" || !badBlocks.LocalBlock {
		t.Fatal("lost block after another lookup failed", err)
	}
	if _, err := compare(base, head, noBlock); err == nil || err.Error() != "unverified_staged_archive" {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, old.SHA256+".zip"), []byte(old.Source), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.BindStaged(base, head, instant, "", noBlock, dir); err == nil {
		t.Fatal("strict inventory accepted a mixed graph")
	}
	b, err := compare(base, head, func(eco, name string) (bool, error) { return eco == "composer" && name == "local/example", nil })
	if err != nil || b.Delta.Status != cidelta.StatusUnmeasured || !slices.Contains(b.Delta.Reasons, "partial_graph_scope") ||
		b.Locked != [2]int{3, 3} || b.Uncovered != [2]int{2, 2} || !b.LocalBlock || len(b.Base) != 1 ||
		len(b.Evidence.Identities) != 2 || b.Staged != 2 || b.Delta.BaseSHA256 != Digest(base) || b.Delta.HeadSHA256 != Digest(head) ||
		len(b.Delta.Introduced) != 1 || len(b.Delta.Introduced[0].Fixed) != 1 {
		t.Fatal(err, b)
	}
	// Even a complete watch cannot turn the subset route into a deployment.
	full, err := compare(lock(old), lock(next), noBlock)
	if err != nil || full.Delta.Status != cidelta.StatusUnmeasured || full.Uncovered != [2]int{} || full.LocalBlock {
		t.Fatal(err, full)
	}
	legacy, _, _ := observed(t, "composer", "acme/lib")
	if _, err := legacy.CompareComposer(base, head, instant, "", noBlock, root); err == nil || !strings.Contains(err.Error(), "packagist_observation_required") {
		t.Fatal(err)
	}
	if _, err := compare(base, head, func(_, name string) (bool, error) {
		if name == "local/meta" {
			return false, errors.New("private reason")
		}
		return false, nil
	}); err == nil || !strings.Contains(err.Error(), "local_blocklist_unreadable") || strings.Contains(err.Error(), "private") {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		bytes.Replace(base, []byte(`"type":"zip"`), []byte(`"type":"path"`), 1),
		bytes.ReplaceAll(base, []byte("acme/lib/zipball/"), []byte("acme/other/zipball/")),
		bytes.Replace(base, []byte(`"packages":`), []byte(`"Packages":[], "packages":`), 1),
		append(bytes.Clone(base), []byte("{}")...),
	} {
		if _, err := compare(bad, head, noBlock); err == nil {
			t.Fatalf("bound invalid lock %s", bad)
		}
	}
}
