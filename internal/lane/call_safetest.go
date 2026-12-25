//go:build linux && safetest

package lane

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// Call runs one exchange between the lane and the auditor by itself, on files
// that a suite names. tests/contract/lane_auditor.sh holds the two to each
// other with it: a real answer of the auditor, read by the code that a command
// reads it with. A call that is given an auditor uses that one.
func Call(g *gate.Gate, m Manager, name string, args []string) int {
	r := &Run{Gate: g, Manager: m, Verb: "install", decision: &decision{}}
	r.watch()
	defer r.unwatch()
	r.Config, _ = os.ReadFile(g.Host.Roots.Config + "/run/config.json")
	dir, err := g.Host.MkdirTemp("lane-call.")
	if err != nil {
		return 125
	}
	defer os.RemoveAll(dir)
	r.Scratch = dir
	call, ok := calls[name]
	if !ok || len(args) < call.args {
		g.Host.Errorf("no such call: %s with %d arguments", name, len(args))
		return 97
	}
	if call.auditor >= 0 {
		if err := r.useAuditor(args[call.auditor]); err != nil {
			g.Host.Errorf("%s: %v", name, err)
			return 97
		}
	}
	code, err := call.run(r, append(args, "", "", ""))
	if err != nil {
		g.Host.Errorf("%s: %v", name, err)
		return 1
	}
	return code
}

// useAuditor puts a program in the auditor's place, with the runner beside it.
func (r *Run) useAuditor(path string) error {
	beside := r.Scratch + "/programs"
	if err := errors.Join(os.Mkdir(beside, 0o700), os.Symlink(path, beside+"/safe-audit")); err != nil {
		return err
	}
	r.Gate.Host.Dir = beside
	return os.Symlink(filepath.Dir(path)+"/safe-run", beside+"/safe-run")
}

func read[T any](path string) (value T, err error) {
	raw, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(raw, &value)
	}
	return value, err
}

func leave(path string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o600)
}

type socketTies struct {
	Roots  []identity                 `json:"roots"`
	Cached []identity                 `json:"cached"`
	Untied []projectlane.SocketUntied `json:"untied"`
}

func ties(graph, roots, targets string) (socketTies, error) {
	target, err := read[struct{ Graph *projectlane.Graph }](graph)
	if err == nil && target.Graph == nil {
		err = errors.New("no graph")
	}
	var named []projectlane.NamedRoot
	var places []string
	if err == nil {
		err = json.Unmarshal([]byte(roots), &named)
	}
	if err == nil && targets != "" {
		err = json.Unmarshal([]byte(targets), &places)
	}
	if err != nil {
		return socketTies{}, err
	}
	tied, untied := Tie(*target.Graph, named, places)
	return socketTies{tied, []identity{}, untied}, nil
}

// The calls, by the name the suite knows each by. args is how many arguments
// one needs at least, auditor the place of the auditor among them.
var calls = map[string]struct {
	args, auditor int
	run           func(r *Run, a []string) (int, error)
}{
	// <auditor> <core> <request> <answer> <deadline> <scratch>
	"socket_call": {6, 0, func(r *Run, a []string) (int, error) {
		request, err := read[socketRequest](a[2])
		if err != nil {
			return 1, err
		}
		raw, why := r.readSocket(request)
		if why != "" {
			r.Say("%s", why)
			return 1, os.WriteFile(a[3], nil, 0o600)
		}
		return 0, os.WriteFile(a[3], raw, 0o600)
	}},
	// <request> <answer> <out> <why>
	"socket_cache_doc": {4, -1, func(r *Run, a []string) (int, error) {
		request, err := read[socketRequest](a[0])
		if err != nil {
			return 1, err
		}
		raw, _ := os.ReadFile(a[1])
		return 0, leave(a[2], cachedBlocks(request.Cached, raw, a[3]))
	}},
	// <request> <answer> <out> <why> <rows written on the way: none here> <untied>
	"socket_roots_doc": {6, -1, func(r *Run, a []string) (int, error) {
		request, err := read[socketRequest](a[0])
		if err != nil {
			return 1, err
		}
		untied, err := read[[]projectlane.SocketUntied](a[5])
		if err != nil {
			return 1, err
		}
		raw, _ := os.ReadFile(a[1])
		return 0, leave(a[2], map[string]any{"roots": socketResults(request.Roots, raw, a[3]), "untied": nonNil(untied)})
	}},
	// <graph> <roots> <out> [<targets>]
	"socket_ties": {3, -1, func(r *Run, a []string) (int, error) {
		tied, err := ties(a[0], a[1], a[3])
		if err != nil {
			return 1, err
		}
		return 0, leave(a[2], tied)
	}},
	// <auditor> <core> <scratch, with the graph> <out>
	"socket_cache_read": {4, 0, func(r *Run, a []string) (int, error) {
		target, err := read[struct{ Graph projectlane.Graph }](a[2] + "/target-graph.json")
		if err != nil {
			return 1, err
		}
		return 0, leave(a[3], r.readSocketCache(target.Graph))
	}},
	// <auditor> <core> <scratch, with the graph> <roots> <cache document> <out> [<targets>]
	"socket_roots_read": {6, 0, func(r *Run, a []string) (int, error) {
		tied, err := ties(a[2]+"/target-graph.json", a[3], a[6])
		if err != nil {
			return 1, err
		}
		doc, err := read[projectlane.SocketEvidence](a[4])
		if err != nil {
			return 1, err
		}
		doc.Untied = tied.Untied
		doc.Roots = r.readScores(tied.Roots)
		return 0, leave(a[5], doc)
	}},
	// <core> <auditor> <scratch> <graph> <out> --no-baseline --evidence <file> [--socket <file>] <lockfile>
	"judge": {8, 1, func(r *Run, a []string) (int, error) {
		in, err := input(r, a[5:])
		if err != nil {
			return 1, err
		}
		report := r.accepted(in)
		return report.Outcome.Exit, leave(a[4], report)
	}},
	// <evidence options> <lockfile>: prints the decision itself, before the lane asks the auditor for an acceptance
	"decide": {1, -1, func(r *Run, a []string) (int, error) {
		in, err := input(r, a)
		if err != nil {
			return 3, err
		}
		report := projectlane.Decide(in)
		return report.Outcome.Exit, json.NewEncoder(r.Gate.Host.Stdout).Encode(report)
	}},
	// <lockfile>: prints the graph the lane reads in it
	"graph": {1, -1, func(r *Run, a []string) (int, error) {
		in, err := input(r, a)
		if err != nil {
			return 3, err
		}
		return 0, json.NewEncoder(r.Gate.Host.Stdout).Encode(map[string]any{"graph": in.Target})
	}},
	// <result of a scan>: prints what the report says of it
	"scan_summary": {1, -1, func(r *Run, a []string) (int, error) {
		raw, err := os.ReadFile(a[0])
		if err != nil {
			return 3, err
		}
		summary, err := projectlane.ReadScanSummary(raw)
		if err != nil {
			return 3, err
		}
		return 0, json.NewEncoder(r.Gate.Host.Stdout).Encode(summary)
	}},
	// <auditor> <entry> <request> <out>
	"store_call": {4, 0, func(r *Run, a []string) (int, error) {
		request, err := read[map[string]any](a[2])
		if err != nil {
			return 1, err
		}
		out, code := r.storeCall(a[1], request)
		return code, os.WriteFile(a[3], out, 0o600)
	}},
	// <auditor> <report> <scratch>
	"revoke": {3, 0, func(r *Run, a []string) (code int, err error) {
		r.decision.report, err = read[projectlane.Report](a[1])
		r.revoke(r.decision)
		return 0, err
	}},
	// <auditor> <core> <report> <scratch> <what the publication verified>
	"audit_roots": {5, 0, func(r *Run, a []string) (code int, err error) {
		if r.decision.report, err = read[projectlane.Report](a[2]); err != nil {
			return 1, err
		}
		published, err := read[projectlane.BindReport](a[4])
		r.auditRoots(published)
		return 0, err
	}},
	// <auditor> <core> <scratch> <name@version> <diagnostic>
	"audit_identity": {5, 0, func(r *Run, a []string) (int, error) {
		name, version, _ := cutVersion(a[3])
		audits := []installed{{identity: identity{Name: name, Version: version}}}
		r.auditInstalled(audits)
		return audits[0].code, os.WriteFile(a[4], audits[0].diagnostic, 0o600)
	}},
	// <name> <version>: prints the record
	"receipt": {2, -1, func(r *Run, a []string) (int, error) {
		var entry any
		if r.receipt(a[0], a[1]) != "" {
			entry = gate.Member(r.store("install-known.json"), "packages", r.key(a[0]))
		}
		raw, err := json.Marshal(entry)
		fmt.Fprintf(r.Gate.Host.Stdout, "%s\n", raw)
		return 0, err
	}},
	"pinned": {2, -1, func(r *Run, a []string) (int, error) {
		return truth(r.pinned(identity{Name: a[0], Version: a[1]})), nil
	}},
	"approved": {2, -1, func(r *Run, a []string) (int, error) {
		return truth(r.approved(identity{Name: a[0], Version: a[1]})), nil
	}},
	// <auditor> <scratch> <verdict> <gate exit> <name> <version>
	"approve": {6, 0, func(r *Run, a []string) (int, error) {
		var exit int
		_, err := fmt.Sscan(a[3], &exit)
		return truth(r.approve(approval{item: identity{Name: a[4], Version: a[5]}, verdict: a[2], exit: exit})), err
	}},
	// <auditor> grant|block <name> <version>
	"host_allow": {4, 0, func(r *Run, a []string) (int, error) {
		id := identity{Name: a[2], Version: a[3]}
		if a[1] == "block" {
			r.grant(id, "advisory override on the host-allow entry", "--accept-block")
		} else {
			r.grant(id, "host-allow grant")
		}
		return truth(r.pinned(id)), nil
	}},
	// The scan's document on stdin.
	"scan_lines": {0, -1, func(r *Run, a []string) (int, error) {
		var doc projectlane.ReportScan
		if err := json.NewDecoder(r.Gate.Host.Stdin).Decode(&doc); err != nil {
			return 1, err
		}
		lines, err := projectlane.RenderReportScan(doc)
		for _, line := range lines {
			r.Gate.Host.Errorf("%s", line)
		}
		return 0, err
	}},
	// <auditor> <project>
	// Text safe did not write, as the lane prints it: <text>, <text>, the two
	// parts of a refusal, the reason of a one-shot route.
	"clean":          {1, -1, func(r *Run, a []string) (int, error) { fmt.Print(laneredact.Text(a[0])); return 0, nil }},
	"clean_controls": {1, -1, func(r *Run, a []string) (int, error) { fmt.Print(laneredact.Controls(a[0])); return 0, nil }},
	"refuse": {2, -1, func(r *Run, a []string) (int, error) {
		r.conclude(Refuse(host.Policy, a[0], a[1]))
		return 0, nil
	}},
	// <report on stdin>
	"scripts_lines": {0, -1, func(r *Run, a []string) (int, error) {
		var report projectlane.ScriptsReport
		if err := json.NewDecoder(os.Stdin).Decode(&report); err != nil {
			return 1, err
		}
		for _, line := range r.scriptLines(report) {
			r.Say("%s", line)
		}
		return 0, nil
	}},
	"oneshot_line": {1, -1, func(r *Run, a []string) (int, error) { r.OneShot(a[0]); return 0, nil }},
	"scan_report": {2, 0, func(r *Run, a []string) (int, error) {
		r.Project = a[1]
		r.Plan.Lockfile = filepath.Join(r.Project, r.Manager.Lockfile())
		r.startScan(scanLimit)
		r.scan()
		return 0, nil
	}},
}

func truth(ok bool) int {
	if ok {
		return 0
	}
	return 1
}

// input reads what a decision rests on from the files a suite names. The
// evidence comes before the acceptances of it.
func input(r *Run, words []string) (in projectlane.Input, err error) {
	hosts, stop := r.Hosts()
	if stop != nil {
		return in, errors.New(stop.Stake)
	}
	for i := 0; i < len(words) && words[i] != ""; i++ {
		var raw []byte
		switch words[i] {
		case "--no-baseline":
		case "--evidence":
			i++
			if raw, err = os.ReadFile(words[i]); err == nil {
				in.Evidence, err = projectlane.ReadEvidence(raw)
			}
		case "--socket":
			i++
			if raw, err = os.ReadFile(words[i]); err == nil {
				var socket projectlane.SocketEvidence
				socket, err = projectlane.ReadSocket(raw)
				in.Socket = &socket
			}
		case "--acceptances":
			i++
			if raw, err = os.ReadFile(words[i]); err == nil {
				in.Evidence.Acceptances, err = projectlane.ReadAcceptances(raw)
			}
		default:
			in.Target, err = projectlane.LoadGraph(words[i], hosts)
		}
		if err != nil {
			return in, err
		}
	}
	return in, nil
}
