package pkgaudit

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"syscall"

	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/strictjson"
)

// The evidence reading tells the project lane what Socket says of the packages
// a command introduces or names, and which packages of its graph a stored score
// blocks. It asks nothing of the operator, writes nothing but the scores it
// read, and its exit status decides nothing.

// A socketFact is Socket's outcome for one version, with the exit status an
// install gate would take for it alone.
type socketFact struct {
	Name     string   `json:"name"`
	Version  string   `json:"version"`
	Outcome  string   `json:"outcome"`
	GateExit int      `json:"gate_exit"`
	Line     string   `json:"line"`
	Causes   []string `json:"causes"`
	Cached   bool     `json:"cached"`
}

func unavailable(name, version, why string) socketFact {
	return socketFact{Name: name, Version: version, Outcome: "unavailable", GateExit: exitInfra, Line: why, Causes: []string{}}
}

// An exactPackage is one version in a request.
type exactPackage struct{ Name, Version string }

func exactPackages(value any) ([]exactPackage, error) {
	items, isList := value.([]any)
	if !isList {
		return nil, errShape
	}
	var out []exactPackage
	for _, item := range items {
		one := exactPackage{text(member(item, "name")), text(member(item, "version"))}
		if one.Name == "" || one.Version == "" {
			return nil, errShape
		}
		out = append(out, one)
	}
	return out, nil
}

type cachedBlock struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Line    string `json:"line"`
}

// facts answers for all the packages of a request, in one process.
func (a *Auditor) facts(ecosystem string) int {
	const shape = `package-audit --evidence-only: expected {"roots":[{"name":..,"version":..}],"cached":[...]} on stdin`
	if host.IsTerminal(a.host.Stdin) {
		return audittool.Fail(a.host, "package-audit --evidence-only: the request is read from stdin; refusing to wait on a terminal")
	}
	raw, err := io.ReadAll(a.host.Stdin)
	if err != nil {
		return audittool.Fail(a.host, shape)
	}
	if strictjson.ExactDocument(raw) != nil {
		return audittool.Fail(a.host, shape)
	}
	request, _ := decode(raw)
	roots, rootsErr := exactPackages(member(request, "roots"))
	cached, cachedErr := exactPackages(member(request, "cached"))
	if rootsErr != nil || cachedErr != nil {
		return audittool.Fail(a.host, shape)
	}
	facts := a.batchFacts(ecosystem, roots)
	blocks, gap := a.cachedBlocks(ecosystem, cached)
	return a.give(struct {
		SchemaVersion int           `json:"schema_version"`
		Roots         []socketFact  `json:"roots"`
		CachedBlocks  []cachedBlock `json:"cached_blocks"`
		CacheGap      string        `json:"cache_gap"`
	}{1, facts, blocks, gap})
}

// cachedBlocks are the packages a stored Socket score knows are malware.
// Nothing is asked of Socket. An entry that is not there says nothing; one that
// is there and cannot be read could be a block, so it is a gap.
func (a *Auditor) cachedBlocks(ecosystem string, wanted []exactPackage) (blocks []cachedBlock, gap string) {
	blocks = []cachedBlock{}
	cache := a.scores()
	if len(wanted) == 0 || cache.life <= 0 {
		return blocks, ""
	}
	info, err := os.Stat(cache.dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return blocks, ""
	case err != nil:
		return blocks, "the Socket cache directory cannot be inspected"
	case !info.IsDir() || syscall.Access(cache.dir, 4|1) != nil:
		return blocks, "the Socket cache directory cannot be read"
	}
	for _, id := range wanted {
		result, age, _, err := cache.read(cacheIdentity{ecosystem, id.Name, id.Version}, a.now())
		switch {
		case errors.Is(err, errNoEntry):
		case errors.Is(err, errInvalidEntry):
			gap = "a Socket cache entry is not valid"
		case err != nil:
			gap = "a Socket cache entry cannot be read"
		case age <= cache.life && result.knownMalware():
			blocks = append(blocks, cachedBlock{id.Name, id.Version, "BLOCK (known malware)"})
		}
	}
	return blocks, gap
}
