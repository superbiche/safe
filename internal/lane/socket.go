//go:build linux

package lane

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/strictjson"
)

// Socket scores what the command names, and nothing else of the graph. A
// blocking result that is already in the cache counts for any public artifact:
// no call is made for those.

type identity = projectlane.Identity

type socketRequest struct {
	Roots  []identity `json:"roots"`
	Cached []identity `json:"cached"`
}

// socketAnswer is the reader's answer before any of its rows is trusted.
type socketAnswer struct {
	SchemaVersion int                `json:"schema_version"`
	Roots         *[]json.RawMessage `json:"roots"`
	CachedBlocks  *[]json.RawMessage `json:"cached_blocks"`
	CacheGap      *string            `json:"cache_gap"`
}

// The seconds a reading of local files may take.
const localReading = 120

// auditorCall runs one bounded entry of the auditor on a request and returns
// what it printed. why says how the call failed, naming it as what.
func (r *Run) auditorCall(what string, limit time.Duration, consent bool, request any, args ...string) (out []byte, why string) {
	raw, err := json.Marshal(request)
	if err != nil {
		return nil, "the " + what + " could not be asked"
	}
	score, fresh := r.Gate.Budgets()
	words := []string{"--socket-budget", strconv.Itoa(score), "--fresh-budget", strconv.Itoa(fresh), "--scratch", r.Scratch}
	if consent {
		words = append(words, "--socket-consent")
	}
	cmd := r.Gate.Auditor(context.Background(), append(words, args...)...)
	var said bytes.Buffer
	cmd.Stdin, cmd.Stdout = bytes.NewReader(raw), &said
	switch code := r.bounded(cmd, limit); code {
	case 0:
		return said.Bytes(), ""
	case gate.TimedOut, 137:
		return nil, "the " + what + " ran out of time"
	default:
		return nil, fmt.Sprintf("the %s exited %d", what, code)
	}
}

func readSocketAnswer(raw []byte) (answer socketAnswer, whole bool) {
	if strictjson.RejectRepeatedMembers(raw) != nil || json.Unmarshal(raw, &answer) != nil {
		return socketAnswer{}, false
	}
	return answer, answer.SchemaVersion == projectlane.SocketSchema && answer.Roots != nil && answer.CachedBlocks != nil && answer.CacheGap != nil
}

// readSocket asks the auditor for what a request names. progress is a file the
// reader appends each result of a root to as it has it, so that a deadline
// loses only what was not read yet.
func (r *Run) readSocket(request socketRequest, consent bool, progress string) (raw []byte, why string) {
	what, limit := "Socket cache reader", r.Gate.AtLeast(localReading)
	args := []string{"package-audit", "--ecosystem", r.Manager.Ecosystem(), "--evidence-only"}
	if len(request.Roots) > 0 {
		what, limit = "Socket evidence reader", r.Gate.Leash(len(request.Roots))
		args = append(args, "--evidence-progress", progress)
	}
	return r.auditorCall(what, limit, consent, request, args...)
}

// readSocketCache asks whether the cache holds a blocking result for a public
// artifact of the graph.
func (r *Run) readSocketCache(target projectlane.Graph) projectlane.SocketEvidence {
	asked := publicIdentities(target)
	if len(asked) == 0 {
		return noSocketEvidence()
	}
	raw, why := r.readSocket(socketRequest{Roots: []identity{}, Cached: asked}, false, "")
	return cachedBlocks(asked, raw, why)
}

func noSocketEvidence() projectlane.SocketEvidence {
	return projectlane.SocketEvidence{SchemaVersion: projectlane.SocketSchema, Roots: []projectlane.SocketRoot{}, CachedBlocks: []projectlane.SocketBlock{}, Untied: []projectlane.SocketUntied{}}
}

// cachedBlocks reads the cache reader's answer about the asked artifacts (none
// when the call failed: why). What cannot be read is a gap beside the sound
// rows.
func cachedBlocks(asked []identity, raw []byte, why string) projectlane.SocketEvidence {
	doc := noSocketEvidence()
	if why != "" {
		doc.CacheGap = why
		return doc
	}
	answer, whole := readSocketAnswer(raw)
	if !whole {
		doc.CacheGap = "the Socket cache reader's answer is not one well-formed document"
		return doc
	}
	seen := map[identity]bool{}
	for _, row := range *answer.CachedBlocks {
		block, ok := wholeSocketRow(row, "cached_blocks", "name", "version", "line")
		if !ok {
			continue
		}
		id := identity{Name: block.CachedBlocks[0].Name, Version: block.CachedBlocks[0].Version}
		if !seen[id] && slices.Contains(asked, id) {
			seen[id] = true
			doc.CachedBlocks = append(doc.CachedBlocks, block.CachedBlocks[0])
		}
	}
	doc.CacheGap = oneLine(*answer.CacheGap)
	if doc.CacheGap == "" && len(doc.CachedBlocks) != len(*answer.CachedBlocks) {
		doc.CacheGap = "the Socket cache reader returned a block row that is not whole or not asked for"
	}
	return doc
}

func oneLine(text string) string {
	return strings.Join(strings.FieldsFunc(text, func(c rune) bool { return c == '\n' || c == '\r' || c == 0 }), " ")
}

// wholeSocketRow reads one row on its own, by the rules of the document it goes
// in, so that a malformed neighbour does not cost the sound rows.
func wholeSocketRow(row json.RawMessage, list string, members ...string) (projectlane.SocketEvidence, bool) {
	var object map[string]json.RawMessage
	if json.Unmarshal(row, &object) != nil {
		return projectlane.SocketEvidence{}, false
	}
	kept := map[string]json.RawMessage{}
	for _, name := range members {
		kept[name] = object[name]
	}
	doc := map[string]any{"schema_version": projectlane.SocketSchema, "roots": []any{}, "cached_blocks": []any{}, "cache_gap": "", "untied": []any{}}
	doc[list] = []any{kept}
	raw, err := json.Marshal(doc)
	if err != nil {
		return projectlane.SocketEvidence{}, false
	}
	read, err := projectlane.ReadSocket(raw)
	return read, err == nil
}

func wholeSocketRoot(row json.RawMessage) (projectlane.SocketRoot, bool) {
	doc, ok := wholeSocketRow(row, "roots", "name", "version", "outcome", "gate_exit", "line", "causes", "cached")
	if !ok {
		return projectlane.SocketRoot{}, false
	}
	root := doc.Roots[0]
	switch root.Outcome {
	case projectlane.SocketAdverse:
		ok = len(root.Causes) > 0
	case projectlane.SocketRateLimited:
		ok = len(root.Causes) > 0 && !slices.ContainsFunc(root.Causes, func(cause string) bool { return cause != "socket_rate_limited" })
	}
	return root, ok
}

// Tie finds what a named package became in the graph. A manager can write
// another version than the one named (npm writes 1.0.0 for 1.0.0+build), so
// the operand is held to the entry it is installed as: the one in the
// workspace the command targets, else the one hoisted to the root. An entry of
// the same name below another workspace is no answer.
//
// tied are the public identities to ask about. An operand that cannot be tied
// is missing evidence, never skipped; one of a private origin is not asked.
func Tie(target projectlane.Graph, roots []projectlane.NamedRoot, targets []string) (tied []identity, untied []projectlane.SocketUntied) {
	if len(targets) == 0 {
		targets = []string{""}
	}
	tied, untied = []identity{}, []projectlane.SocketUntied{}
	for _, root := range uniqueRoots(roots) {
		var direct []projectlane.Occurrence
		for _, dir := range targets {
			direct = append(direct, directEntries(target.Occurrences, dir, root.Name)...)
		}
		public := slices.ContainsFunc(direct, func(o projectlane.Occurrence) bool { return o.Public })
		if len(direct) > 0 && !public {
			continue
		}
		plain, _, _ := strings.Cut(root.Version, "+")
		var hits []identity
		for _, entry := range direct {
			if entry.Public && entry.Kind == "registry" && (entry.Version == root.Version || entry.Version == plain) && !slices.Contains(hits, entry.Identity()) {
				hits = append(hits, entry.Identity())
			}
		}
		if len(hits) != 1 {
			untied = append(untied, projectlane.SocketUntied{Name: root.Name, Version: root.Version})
		} else if !slices.Contains(tied, hits[0]) {
			tied = append(tied, hits[0])
		}
	}
	return tied, untied
}

func directEntries(all []projectlane.Occurrence, dir, name string) []projectlane.Occurrence {
	at := func(path string) (found []projectlane.Occurrence) {
		for _, o := range all {
			if o.Path == path && o.Name == name {
				found = append(found, o)
			}
		}
		return found
	}
	if dir != "" {
		if own := at(dir + "/node_modules/" + name); len(own) > 0 {
			return own
		}
	}
	return at("node_modules/" + name)
}

func uniqueRoots(roots []projectlane.NamedRoot) []projectlane.NamedRoot {
	out := slices.Clone(roots)
	slices.SortFunc(out, func(a, b projectlane.NamedRoot) int {
		return strings.Compare(a.Name+"\x00"+a.Version, b.Name+"\x00"+b.Version)
	})
	return slices.Compact(out)
}

func publicIdentities(graph projectlane.Graph) []identity {
	out := []identity{}
	for _, o := range graph.Occurrences {
		if o.Public {
			out = append(out, o.Identity())
		}
	}
	slices.SortFunc(out, func(a, b identity) int { return strings.Compare(a.Name+"\x00"+a.Version, b.Name+"\x00"+b.Version) })
	return slices.Compact(out)
}

// readSocketRoots reads the results of the given identities in one call.
// Exactly one consistent row per identity counts. A row that is missing,
// repeated or that contradicts itself becomes an unavailable result, never a
// clear one.
func (r *Run) readSocketRoots(asked []identity, consent bool) ([]projectlane.SocketRoot, error) {
	if len(asked) == 0 {
		return []projectlane.SocketRoot{}, nil
	}
	progress := r.Scratch + "/socket-roots.progress"
	if err := os.WriteFile(progress, nil, 0o600); err != nil {
		return nil, err
	}
	raw, why := r.readSocket(socketRequest{Roots: asked, Cached: []identity{}}, consent, progress)
	written, err := os.ReadFile(progress)
	if err != nil {
		written = nil
	}
	return socketResults(asked, raw, written, why), nil
}

// socketResults reads the reader's answer about the asked packages (none when
// the call failed: why) beside what it wrote on the way.
func socketResults(asked []identity, raw, written []byte, why string) []projectlane.SocketRoot {
	var final []json.RawMessage
	if why == "" {
		answer, whole := readSocketAnswer(raw)
		if whole {
			final = *answer.Roots
		} else {
			why = "the Socket evidence reader's answer is not one well-formed document"
		}
	}
	return socketRoots(asked, final, progressRows(written, len(asked)), why)
}

// progressRows are the rows the reader wrote on its way. One reader writes one
// row per identity: more than a few times that many is not read.
func progressRows(raw []byte, asked int) []json.RawMessage {
	var rows []json.RawMessage
	for i, line := range bytes.Split(raw, []byte("\n")) {
		if i > 2*asked+8 {
			break
		}
		if len(line) > 0 && strictjson.RejectRepeatedMembers(line) == nil && json.Valid(line) {
			rows = append(rows, line)
		}
	}
	return rows
}

// socketRoots holds the final rows (none when the call failed: why) against
// the rows written on the way.
func socketRoots(asked []identity, final, progress []json.RawMessage, why string) []projectlane.SocketRoot {
	about := func(rows []json.RawMessage, id identity) (found []json.RawMessage) {
		for _, row := range rows {
			var named identity
			if json.Unmarshal(row, &named) == nil && named == id {
				found = append(found, row)
			}
		}
		return found
	}
	out := make([]projectlane.SocketRoot, 0, len(asked))
	for _, id := range asked {
		unavailable := func(why string) projectlane.SocketRoot {
			return projectlane.SocketRoot{Name: id.Name, Version: id.Version, Outcome: projectlane.SocketUnavailable, GateExit: 11,
				Line: "audit infrastructure unavailable (" + why + ")", Causes: []string{}}
		}
		answers, before := about(final, id), about(progress, id)
		const inconsistent = "the reader answered inconsistently for this package"
		if why != "" {
			root, ok := projectlane.SocketRoot{}, false
			if len(before) == 1 {
				root, ok = wholeSocketRoot(before[0])
			}
			switch {
			case ok:
				out = append(out, root)
			case len(before) == 0:
				out = append(out, unavailable(why))
			default:
				out = append(out, unavailable(inconsistent))
			}
			continue
		}
		switch {
		case len(answers) == 0 && len(before) > 0:
			out = append(out, unavailable("the reader's final answer does not hold this package, a row it wrote on the way does"))
			continue
		case len(answers) == 0:
			out = append(out, unavailable("the reader's answer does not hold this package"))
			continue
		case len(answers) > 1:
			out = append(out, unavailable(inconsistent))
			continue
		}
		root, ok := wholeSocketRoot(answers[0])
		if !ok {
			out = append(out, unavailable(inconsistent))
			continue
		}
		for _, row := range before {
			if earlier, whole := wholeSocketRoot(row); !whole || !sameSocketRoot(earlier, root) {
				root = unavailable("the reader's final answer and a row it wrote on the way disagree for this package")
				break
			}
		}
		out = append(out, root)
	}
	return out
}

func sameSocketRoot(a, b projectlane.SocketRoot) bool {
	return slices.Equal(a.Causes, b.Causes) && a.Name == b.Name && a.Version == b.Version && a.Outcome == b.Outcome &&
		a.GateExit == b.GateExit && a.Line == b.Line && a.Cached == b.Cached
}
