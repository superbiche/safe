//go:build linux

package yarn

import (
	"strings"
	"testing"
)

func TestSettingsAreAddedBelowTheOnesThereAre(t *testing.T) {
	added := map[string]any{"compressionLevel": "mixed", "approvedGitRepositories": []any{"**"}, "npmMinimalAgeGate": "0"}
	block := "approvedGitRepositories:\n  - \"**\"\n\ncompressionLevel: mixed\n\nnpmMinimalAgeGate: 0\n"
	for before, want := range map[string]string{
		"":                                    block,
		"# why\nnodeLinker: node-modules\n":   "# why\nnodeLinker: node-modules\n\n" + block,
		"nodeLinker: node-modules":            "nodeLinker: node-modules\n\n" + block,
		"nodeLinker: node-modules\r\n":        "nodeLinker: node-modules\r\n\r\n" + strings.ReplaceAll(block, "\n", "\r\n"),
		"{nodeLinker: node-modules}\n":        "",
		"compressionLevel: 0\n":               "",
		"nodeLinker: node-modules\n---\na: b": "",
	} {
		got, err := extended([]byte(before), added)
		if string(got) != want || (err == nil) != (want != "") {
			t.Errorf("%q becomes %q, %v", before, got, err)
		}
	}
}

func TestAChecksumOfAnotherCacheIsStale(t *testing.T) {
	sum := strings.Repeat("0a", 64)
	lock := func(first, conditions string) *lockfile {
		return &lockfile{cacheKey: "10", entries: []*entry{{checksum: first + "/" + sum, conditions: conditions}, {checksum: "10/" + sum}, {}}}
	}
	if lock("10", "").stale() || lock("8", "os=darwin").stale() || !lock("8", "").stale() {
		t.Error("the wrong lockfile is stale")
	}
}
