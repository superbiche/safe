//go:build linux

package lane

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/strictjson"
)

// Socket scores what the command introduces or names, in one call for all of
// it. What it says informs: only a package it knows is malware holds the
// command back, and such a result that is already in the cache counts for any
// public artifact of the graph.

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

func readSocketAnswer(raw []byte) (answer socketAnswer, whole bool) {
	if strictjson.RejectRepeatedMembers(raw) != nil || json.Unmarshal(raw, &answer) != nil {
		return socketAnswer{}, false
	}
	return answer, answer.SchemaVersion == projectlane.SocketSchema && answer.Roots != nil && answer.CachedBlocks != nil && answer.CacheGap != nil
}

// readSocket asks the auditor for what a request names and returns what it
// printed. why says how the call failed.
func (r *Run) readSocket(request socketRequest) (out []byte, why string) {
	what, limit := "Socket cache reader", localReading
	if calls := (len(request.Roots) + socketCall - 1) / socketCall; calls > 0 {
		what, limit = "Socket evidence reader", calls*socketSeconds
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return nil, "the " + what + " could not be asked"
	}
	cmd := r.Gate.Auditor(context.Background(), "--scratch", r.Scratch, "package-audit", "--ecosystem", r.Manager.Ecosystem(), "--evidence-only", "--batch")
	var said bytes.Buffer
	cmd.Stdin, cmd.Stdout = bytes.NewReader(raw), &said
	switch code := r.bounded(cmd, r.Gate.AtLeast(limit)); code {
	case 0:
		return said.Bytes(), ""
	case gate.TimedOut, 137:
		return nil, "the " + what + " ran out of time"
	default:
		return nil, fmt.Sprintf("the %s exited %d", what, code)
	}
}

// readSocketCache asks whether the cache holds a blocking result for a public
// artifact of the graph.
func (r *Run) readSocketCache(target projectlane.Graph) projectlane.SocketEvidence {
	asked := publicIdentities(target)
	if len(asked) == 0 {
		return noSocketEvidence()
	}
	raw, why := r.readSocket(socketRequest{Roots: []identity{}, Cached: asked})
	return cachedBlocks(asked, raw, why)
}

func noSocketEvidence() projectlane.SocketEvidence {
	return projectlane.SocketEvidence{SchemaVersion: projectlane.SocketSchema, Informs: true, Roots: []projectlane.SocketRoot{}, CachedBlocks: []projectlane.SocketBlock{}, Untied: []projectlane.SocketUntied{}}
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
			direct = append(direct, directEntries(target, dir, root.Name)...)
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

func directEntries(graph projectlane.Graph, dir, name string) (found []projectlane.Occurrence) {
	for _, place := range graph.Places(dir, name) {
		for _, o := range graph.Occurrences {
			if o.Path == place && o.Name == name {
				found = append(found, o)
			}
		}
		if len(found) > 0 && graph.Nearest() {
			break
		}
	}
	return found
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
	slices.SortFunc(out, byIdentity)
	return slices.Compact(out)
}

func byIdentity(a, b identity) int {
	return strings.Compare(a.Name+"\x00"+a.Version, b.Name+"\x00"+b.Version)
}

// introducedIdentities are the public artifacts the command adds to the
// project.
func introducedIdentities(d *decision) []identity {
	added := map[projectlane.ArtifactKey]bool{}
	for _, item := range d.difference.Introduced {
		added[item.ArtifactKey] = true
	}
	var graph projectlane.Graph
	for _, o := range d.target.Occurrences {
		if added[o.Key()] {
			graph.Occurrences = append(graph.Occurrences, o)
		}
	}
	return publicIdentities(graph)
}

// One call scores up to socketCall packages, and the auditor ends it after a
// minute. The lane allows it a little more, for the reading of the login.
const (
	socketCall    = 1024
	socketSeconds = 90
)

// readScores reads what Socket says of the given packages, a row for each.
func (r *Run) readScores(asked []identity) []projectlane.SocketRoot {
	if len(asked) == 0 {
		return []projectlane.SocketRoot{}
	}
	raw, why := r.readSocket(socketRequest{Roots: asked, Cached: []identity{}})
	return socketResults(asked, raw, why)
}

// socketResults reads the reader's answer about the asked packages (none when
// the call failed: why), and holds it to exactly one consistent row for each.
// A row that is missing, repeated or that contradicts itself becomes an
// unavailable result, never a clear one.
func socketResults(asked []identity, raw []byte, why string) []projectlane.SocketRoot {
	var rows []json.RawMessage
	if why == "" {
		if answer, whole := readSocketAnswer(raw); whole {
			rows = *answer.Roots
		} else {
			why = "the Socket evidence reader's answer is not one well-formed document"
		}
	}
	about := map[identity][]json.RawMessage{}
	for _, row := range rows {
		var named identity
		if json.Unmarshal(row, &named) == nil {
			about[named] = append(about[named], row)
		}
	}
	out := make([]projectlane.SocketRoot, 0, len(asked))
	for _, id := range asked {
		missing := why
		switch found := about[id]; {
		case missing != "":
		case len(found) == 0:
			missing = "the reader's answer does not hold this package"
		case len(found) == 1:
			doc, whole := wholeSocketRow(found[0], "roots", "name", "version", "outcome", "gate_exit", "line", "causes", "cached")
			if whole && (doc.Roots[0].Outcome != projectlane.SocketAdverse || len(doc.Roots[0].Causes) > 0) {
				out = append(out, doc.Roots[0])
				continue
			}
			fallthrough
		default:
			missing = "the reader answered inconsistently for this package"
		}
		out = append(out, projectlane.SocketRoot{Name: id.Name, Version: id.Version, Outcome: projectlane.SocketUnavailable, GateExit: 11,
			Line: "audit infrastructure unavailable (" + missing + ")", Causes: []string{}})
	}
	return out
}
