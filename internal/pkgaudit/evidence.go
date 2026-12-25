package pkgaudit

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/auditcli"
	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/strictjson"
)

// The evidence reading of a package tells the project lane what Socket says of
// it. It is the ordinary audit without its end: nothing is asked of the
// operator, no store is written, and the exit status decides nothing.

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

// fact reads Socket for one question.
func (a *Auditor) fact(q *question) (socketFact, error) {
	switch q.ecosystem {
	case "npm", "go", "python", "php":
		// What Socket knows under a private name is another package.
		view, err := a.privateView()
		if err != nil || view != nil && isPrivate(view.Match(registeredAs(q.ecosystem), q.name)) {
			return unavailable(q.name, q.version, "Socket evidence is not applied to a private-origin artifact"), nil
		}
	}
	t, err := a.examine(q)
	if err != nil {
		return socketFact{}, err
	}
	f := socketFact{Name: q.name, Version: t.version, Line: t.Lines.Socket, Causes: []string{}, Cached: t.socket.Cached}
	for _, cause := range t.Causes {
		if strings.HasPrefix(cause, "socket_") {
			f.Causes = append(f.Causes, cause)
		}
	}
	switch {
	case !t.resolved.ok:
		f.Outcome, f.GateExit = "unavailable", exitInfra
	case slices.Contains(f.Causes, "socket_malware"):
		f.Outcome, f.GateExit = "blocked", exitBlock
	case t.SocketConsent.Required:
		f.Outcome, f.GateExit = "consent_required", exitConsent
	case t.SocketPending:
		f.Outcome, f.GateExit = "pending", exitPending
	case len(f.Causes) == 0:
		f.Outcome, f.GateExit = "clear", exitGO
	case onlyRateLimit(f.Causes):
		f.Outcome, f.GateExit = "rate_limited", exitRateLimit
	case onlyOutages(f.Causes):
		f.Outcome, f.GateExit = "unavailable", exitInfra
	default:
		f.Outcome, f.GateExit = "adverse", exitWarn
	}
	return f, nil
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

// facts answers for all the packages a project command names, in one process.
// progress is a file that gets each answer as soon as it is known: the lane
// ends the command at its deadline, and keeps what was read. batch is the
// reading of the compiled lane: one call for all the packages, and only known
// malware is a block.
func (a *Auditor) facts(ecosystem, progress string, batch bool) int {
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
	answer := struct {
		SchemaVersion int           `json:"schema_version"`
		Roots         []socketFact  `json:"roots"`
		CachedBlocks  []cachedBlock `json:"cached_blocks"`
		CacheGap      string        `json:"cache_gap"`
	}{SchemaVersion: 1, Roots: []socketFact{}}
	if batch {
		answer.Roots = a.batchFacts(ecosystem, roots)
		answer.CachedBlocks, answer.CacheGap = a.cachedBlocks(ecosystem, cached, (*envelope).knownMalware, "BLOCK (known malware)")
		return a.give(answer)
	}
	for _, root := range roots {
		fact := socketFact{}
		q, err := a.ask(auditcli.PackageArgs{Spec: root.Name + "@" + root.Version, Ecosystem: ecosystem, Op: "install"})
		if err == nil {
			fact, err = a.fact(q)
		}
		if err != nil {
			fact = unavailable(root.Name, root.Version, "audit infrastructure unavailable ("+audittool.Clean(err.Error())+")")
		}
		answer.Roots = append(answer.Roots, fact)
		if progress != "" {
			appendLine(progress, fact)
		}
	}
	critical := func(e *envelope) bool { return e.class() == "malware" }
	answer.CachedBlocks, answer.CacheGap = a.cachedBlocks(ecosystem, cached, critical, "BLOCK (critical supply-chain-risk alert)")
	return a.give(answer)
}

func appendLine(path string, value any) {
	line, err := jsonLine(value)
	if err != nil {
		return
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer file.Close()
	file.Write(line) //nolint:errcheck
}

// cachedBlocks are the packages that a stored Socket score blocks. Nothing is
// asked of Socket. An entry that is not there says nothing; one that is there
// and cannot be read could be a block, so it is a gap.
func (a *Auditor) cachedBlocks(ecosystem string, wanted []exactPackage, blocked func(*envelope) bool, line string) (blocks []cachedBlock, gap string) {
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
		case age <= cache.life && blocked(result):
			blocks = append(blocks, cachedBlock{id.Name, id.Version, line})
		}
	}
	return blocks, gap
}
