package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/strictjson"
)

// The project-lane subcommands are the judging core as pure commands over
// files: they read lockfiles and an evidence document, touch nothing else, and
// print one JSON document. A person can run them on two lockfiles and an
// evidence file to read what a change would introduce; the gate calls the same
// commands. Exit 0 means a document was written, whatever it says (the
// outcome is IN the document); exit 2 is usage; exit 3 is an input that cannot
// be read, never an empty result. project-decide is the one command whose exit
// carries its outcome (0 clear, otherwise the class's 100, 102 or 104).

const (
	projectGraphUsage   = "safe-core: usage: safe-core project-graph [--any-version] [--project-root <dir>] [--private-origins] [--registry-host <host>]... [--public-evidence-host <host>]... <lockfile>"
	projectDiffUsage    = "safe-core: usage: safe-core project-diff [--private-origins] [--registry-host <host>]... [--public-evidence-host <host>]... (--baseline <lockfile> | --no-baseline) <target-lockfile>"
	projectDecideUsage  = "safe-core: usage: safe-core project-decide [--private-origins] [--registry-host <host>]... [--public-evidence-host <host>]... (--baseline <lockfile> | --no-baseline) --evidence <file> [--acceptances <file>] [--releases <file>] [--socket <file>] [--bundles <file>] [--confirmations <file>] <target-lockfile>"
	projectBundlesUsage = "safe-core: usage: safe-core project-bundles [--private-origins] [--registry-host <host>]... (--list | --tarballs <dir>) <lockfile>"
)

// projectLaneSchema versions the documents the graph and diff commands print.
const projectLaneSchema = 1

// loadPrivateOrigins reads the operator's private-registry stores from the
// roots record beside this program (never from caller-supplied paths). An
// unreadable roots record, store, or follow.signers setting exits 100 with a
// repair line, never "nothing is registered".
func loadPrivateOrigins(stderr io.Writer) (*privtrust.View, int) {
	rts, rerr := loadRoots()
	if rerr != nil {
		fmt.Fprintln(stderr, rerr)
		return nil, 100
	}
	view, err := privtrust.LoadStrict(privtrust.StoresForConfigRoot(rts.Config))
	if err != nil {
		if errors.Is(err, privtrust.ErrInvalidSigners) {
			fmt.Fprintf(stderr, "safe-core: BLOCKED — follow.signers in the run configuration cannot be read (%v); repair follow.signers to a list of fingerprints and retry; details: safe explain\n", err)
		} else {
			fmt.Fprintf(stderr, "safe-core: BLOCKED — the private-registry stores cannot be read (%v); repair them at an operator terminal and retry; details: safe explain\n", err)
		}
		return nil, 100
	}
	return view, 0
}

type projectArgs struct {
	registryHosts  []string
	publicHosts    []string
	privateOrigins bool
	baseline       string
	noBaseline     bool
	evidence       string
	acceptances    string
	releases       string
	socket         string
	bundles        string
	confirmations  string
	target         string
}

// hosts are the two host sets the core takes: where artifacts may be bound
// (--registry-host) and whose artifacts public evidence may speak for
// (--public-evidence-host), each in addition to npm's public registry, plus
// the operator's effective private-registry view when --private-origins is set.
func (p projectArgs) hosts(private *privtrust.View) projectlane.Hosts {
	return projectlane.Hosts{Registry: p.registryHosts, PublicEvidence: p.publicHosts, Private: private}
}

func parseProjectArgs(args []string, allowBaseline, needEvidence bool) (projectArgs, bool) {
	var parsed projectArgs
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--registry-host", "--public-evidence-host", "--baseline", "--evidence", "--acceptances", "--releases", "--socket", "--bundles", "--confirmations":
			if i+1 >= len(args) || args[i+1] == "" {
				return projectArgs{}, false
			}
			value := args[i+1]
			i++
			switch args[i-1] {
			case "--registry-host":
				parsed.registryHosts = append(parsed.registryHosts, value)
			case "--public-evidence-host":
				parsed.publicHosts = append(parsed.publicHosts, value)
			case "--baseline":
				if !allowBaseline || parsed.baseline != "" {
					return projectArgs{}, false
				}
				parsed.baseline = value
			case "--evidence":
				if !needEvidence || parsed.evidence != "" {
					return projectArgs{}, false
				}
				parsed.evidence = value
			case "--acceptances":
				if !needEvidence || parsed.acceptances != "" {
					return projectArgs{}, false
				}
				parsed.acceptances = value
			case "--releases":
				if !needEvidence || parsed.releases != "" {
					return projectArgs{}, false
				}
				parsed.releases = value
			case "--socket":
				if !needEvidence || parsed.socket != "" {
					return projectArgs{}, false
				}
				parsed.socket = value
			case "--bundles":
				if !needEvidence || parsed.bundles != "" {
					return projectArgs{}, false
				}
				parsed.bundles = value
			case "--confirmations":
				if !needEvidence || parsed.confirmations != "" {
					return projectArgs{}, false
				}
				parsed.confirmations = value
			}
		case "--no-baseline":
			if !allowBaseline {
				return projectArgs{}, false
			}
			parsed.noBaseline = true
		case "--private-origins":
			parsed.privateOrigins = true
		default:
			if len(args[i]) > 1 && args[i][0] == '-' || parsed.target != "" {
				return projectArgs{}, false
			}
			parsed.target = args[i]
		}
	}
	if parsed.target == "" {
		return projectArgs{}, false
	}
	if allowBaseline && (parsed.noBaseline == (parsed.baseline != "")) {
		return projectArgs{}, false
	}
	if needEvidence && parsed.evidence == "" {
		return projectArgs{}, false
	}
	return parsed, true
}

func printJSON(stdout io.Writer, name string, stderr io.Writer, document any) int {
	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(document); err != nil {
		fmt.Fprintf(stderr, "safe-core: %s: write JSON: %v\n", name, err)
		return 3
	}
	return 0
}

// projectGraph prints the artifact graph of a lockfile and whether safe can
// bind every artifact in it.
func projectGraph(args []string, stdout, stderr io.Writer) int {
	// --any-version reads the package map whatever the declared lockfile version says, and
	// --project-root names the project directory, against which a link target is resolved on the
	// filesystem (a link inside the project in the lockfile's text can still leave it).
	anyVersion, root := false, ""
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--any-version":
			anyVersion = true
		case "--project-root":
			if i+1 >= len(args) || args[i+1] == "" || root != "" {
				fmt.Fprintln(stderr, projectGraphUsage)
				return 2
			}
			root = args[i+1]
			i++
		default:
			rest = append(rest, args[i])
		}
	}
	parsed, ok := parseProjectArgs(rest, false, false)
	if !ok {
		fmt.Fprintln(stderr, projectGraphUsage)
		return 2
	}
	var private *privtrust.View
	if parsed.privateOrigins {
		var code int
		private, code = loadPrivateOrigins(stderr)
		if code != 0 {
			return code
		}
	}
	load := projectlane.LoadGraph
	if anyVersion {
		load = projectlane.LoadGraphAnyVersion
	}
	graph, err := load(parsed.target, parsed.hosts(private))
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: project-graph: %v\n", err)
		return 3
	}
	bindability := projectlane.CheckBindable(graph, parsed.registryHosts)
	if root != "" {
		bindability, err = projectlane.CheckLinksInRoot(graph, bindability, root)
		if err != nil {
			fmt.Fprintf(stderr, "safe-core: project-graph: %v\n", err)
			return 3
		}
	}
	return printJSON(stdout, "project-graph", stderr, struct {
		SchemaVersion int                     `json:"schema_version"`
		Graph         projectlane.Graph       `json:"graph"`
		Bindability   projectlane.Bindability `json:"bindability"`
	}{projectLaneSchema, graph, bindability})
}

// loadBaseline reads the baseline a command names. An explicit --no-baseline
// is the empty graph; a baseline that was named and cannot be read is returned
// as an error text for the decision to carry as missing evidence, never as an
// empty graph.
func loadBaseline(parsed projectArgs, private *privtrust.View) (graph projectlane.Graph, unreadable string) {
	if parsed.noBaseline {
		return projectlane.Graph{}, ""
	}
	graph, err := projectlane.LoadGraph(parsed.baseline, parsed.hosts(private))
	if err != nil {
		return projectlane.Graph{}, err.Error()
	}
	return graph, ""
}

// projectDiff prints what the target lockfile introduces over the baseline,
// with the exact public identities an advisory reading must cover.
func projectDiff(args []string, stdout, stderr io.Writer) int {
	parsed, ok := parseProjectArgs(args, true, false)
	if !ok {
		fmt.Fprintln(stderr, projectDiffUsage)
		return 2
	}
	var private *privtrust.View
	if parsed.privateOrigins {
		var code int
		private, code = loadPrivateOrigins(stderr)
		if code != 0 {
			return code
		}
	}
	target, err := projectlane.LoadGraph(parsed.target, parsed.hosts(private))
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: project-diff: %v\n", err)
		return 3
	}
	baseline, unreadable := loadBaseline(parsed, private)
	if unreadable != "" {
		fmt.Fprintf(stderr, "safe-core: project-diff: baseline: %s\n", unreadable)
		return 3
	}
	union := map[projectlane.Identity]struct{}{}
	for _, identity := range append(baseline.Identities(), target.Identities()...) {
		union[identity] = struct{}{}
	}
	request := make([]projectlane.Identity, 0, len(union))
	for identity := range union {
		request = append(request, identity)
	}
	sort.Slice(request, func(i, j int) bool {
		if request[i].Name != request[j].Name {
			return request[i].Name < request[j].Name
		}
		return request[i].Version < request[j].Version
	})
	difference := projectlane.Diff(baseline, target)
	// The identities the cooldown judges (see projectlane.CooldownCandidates), with the host each is read from.
	cooldown := []projectlane.ReleaseQuery{}
	for _, candidate := range projectlane.CooldownCandidates(difference, target) {
		cooldown = append(cooldown, projectlane.ReleaseQuery{Name: candidate.Name, Version: candidate.Version, Host: candidate.Host})
	}
	return printJSON(stdout, "project-diff", stderr, struct {
		SchemaVersion   int                        `json:"schema_version"`
		Difference      projectlane.Difference     `json:"difference"`
		Bindability     projectlane.Bindability    `json:"bindability"`
		EvidenceRequest []projectlane.Identity     `json:"evidence_request"`
		CooldownRequest []projectlane.ReleaseQuery `json:"cooldown_request"`
	}{projectLaneSchema, difference, projectlane.CheckBindable(target, parsed.registryHosts), request, cooldown})
}

// projectDecide prints the decision report over two lockfiles and an evidence
// document, with the standing acceptances as a separate document: the caller
// hands both files as they are and never merges or re-encodes either.
//
// The exit status is the outcome's: 0 when the decision is clear, otherwise the
// exit of the class left (100, 102, 104; an unbound graph is 102). The report
// is printed whatever the status. Usage is 2 and an input that cannot be read
// is 3, neither of which an outcome can be.
//
// Evidence that cannot be read is exit 3, never a report: a decision over
// evidence nobody could read would vouch for a check that did not happen. A
// baseline that cannot be read is different: it is evidence about the project,
// and the report carries it as missing evidence.
func projectDecide(args []string, stdout, stderr io.Writer) int {
	parsed, ok := parseProjectArgs(args, true, true)
	if !ok {
		fmt.Fprintln(stderr, projectDecideUsage)
		return 2
	}
	raw, err := os.ReadFile(parsed.evidence)
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: project-decide: read evidence: %v\n", err)
		return 3
	}
	evidence, err := projectlane.ReadEvidence(raw)
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: project-decide: %v\n", err)
		return 3
	}
	if parsed.acceptances != "" {
		rawAcceptances, err := os.ReadFile(parsed.acceptances)
		if err != nil {
			fmt.Fprintf(stderr, "safe-core: project-decide: read acceptances: %v\n", err)
			return 3
		}
		if evidence.Acceptances, err = projectlane.ReadAcceptances(rawAcceptances); err != nil {
			fmt.Fprintf(stderr, "safe-core: project-decide: %v\n", err)
			return 3
		}
	}
	var releases *projectlane.Releases
	if parsed.releases != "" {
		rawReleases, err := os.ReadFile(parsed.releases)
		if err != nil {
			fmt.Fprintf(stderr, "safe-core: project-decide: read releases: %v\n", err)
			return 3
		}
		read, err := projectlane.ReadReleases(rawReleases)
		if err != nil {
			fmt.Fprintf(stderr, "safe-core: project-decide: %v\n", err)
			return 3
		}
		releases = &read
	}
	var socket *projectlane.SocketEvidence
	if parsed.socket != "" {
		rawSocket, err := os.ReadFile(parsed.socket)
		if err != nil {
			fmt.Fprintf(stderr, "safe-core: project-decide: read socket evidence: %v\n", err)
			return 3
		}
		read, err := projectlane.ReadSocket(rawSocket)
		if err != nil {
			fmt.Fprintf(stderr, "safe-core: project-decide: %v\n", err)
			return 3
		}
		socket = &read
	}
	var bundles *projectlane.Bundles
	if parsed.bundles != "" {
		rawBundles, err := os.ReadFile(parsed.bundles)
		if err != nil {
			fmt.Fprintf(stderr, "safe-core: project-decide: read bundles: %v\n", err)
			return 3
		}
		read, err := projectlane.ReadBundlesDocument(rawBundles)
		if err != nil {
			fmt.Fprintf(stderr, "safe-core: project-decide: %v\n", err)
			return 3
		}
		bundles = &read
	}
	var confirmations projectlane.Confirmations
	if parsed.confirmations != "" {
		rawConfirmations, err := os.ReadFile(parsed.confirmations)
		if err != nil {
			fmt.Fprintf(stderr, "safe-core: project-decide: read confirmations: %v\n", err)
			return 3
		}
		if confirmations, err = projectlane.ReadConfirmations(rawConfirmations); err != nil {
			fmt.Fprintf(stderr, "safe-core: project-decide: %v\n", err)
			return 3
		}
		evidence.Answered = confirmations.Answered
	}
	var private *privtrust.View
	if parsed.privateOrigins {
		var code int
		private, code = loadPrivateOrigins(stderr)
		if code != 0 {
			return code
		}
	}
	target, err := projectlane.LoadGraph(parsed.target, parsed.hosts(private))
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: project-decide: %v\n", err)
		return 3
	}
	rawTarget, err := os.ReadFile(parsed.target)
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: project-decide: %v\n", err)
		return 3
	}
	target.MarkExtraneous(rawTarget, false)
	baseline, unreadable := loadBaseline(parsed, private)
	report := projectlane.Decide(projectlane.Input{
		Baseline: baseline, BaselineError: unreadable, HasBaseline: !parsed.noBaseline,
		Target: target, Evidence: evidence, RegistryHosts: parsed.registryHosts, Releases: releases, Socket: socket, Bundles: bundles, Confirmations: confirmations,
	})
	if code := printJSON(stdout, "project-decide", stderr, report); code != 0 {
		return code
	}
	return report.Outcome.Exit
}

// projectBundles compares the bundled entries of a lockfile with the tarballs that carry them (see projectlane.ReadBundles), in
// two steps, because npm fetches and this program does not: --list prints the artifacts whose tarballs are needed, each with the
// name of the directory its tarball goes in, and --tarballs <dir> prints the reading of every bundled entry from what was put
// there. A tarball that is missing, or cannot be read, is in the document, not a failure of the command.
func projectBundles(args []string, stdout, stderr io.Writer) int {
	list, dir := false, ""
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--list":
			list = true
		case "--tarballs":
			if i+1 >= len(args) || args[i+1] == "" || dir != "" {
				fmt.Fprintln(stderr, projectBundlesUsage)
				return 2
			}
			dir = args[i+1]
			i++
		default:
			rest = append(rest, args[i])
		}
	}
	parsed, ok := parseProjectArgs(rest, false, false)
	if !ok || list == (dir != "") {
		fmt.Fprintln(stderr, projectBundlesUsage)
		return 2
	}
	var private *privtrust.View
	if parsed.privateOrigins {
		var code int
		private, code = loadPrivateOrigins(stderr)
		if code != 0 {
			return code
		}
	}
	graph, err := projectlane.LoadGraph(parsed.target, parsed.hosts(private))
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: project-bundles: %v\n", err)
		return 3
	}
	if list {
		return printJSON(stdout, "project-bundles", stderr, projectlane.ListBundleCovers(graph))
	}
	return printJSON(stdout, "project-bundles", stderr, projectlane.ReadBundles(graph, dir))
}

// repeatedMembers reads one JSON document on stdin and prints, as a JSON
// array, the path of every object member named a second time in its object
// (see strictjson.RepeatedMemberPaths). Exit 0: none found, prints []. Exit 1:
// some found, prints their paths. Exit 3: the input is not one valid JSON
// document, or could not be read to its end. Exit 2: usage. The advisory
// readers of safe audit call it before they trust an OSV answer and treat any
// other status as an unusable checker, never as a clean answer.
func repeatedMembers(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "safe-core: usage: safe-core repeated-members < document.json")
		return 2
	}
	raw, err := io.ReadAll(stdin)
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: repeated-members: read: %v\n", err)
		return 3
	}
	paths, err := strictjson.RepeatedMemberPaths(raw)
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: repeated-members: %v\n", err)
		return 3
	}
	if code := printJSON(stdout, "repeated-members", stderr, paths); code != 0 {
		return code
	}
	if len(paths) > 0 {
		return 1
	}
	return 0
}

const projectAdmitUsage = "safe-core: usage: safe-core project-admit [--private-origins] [--registries-only] [--allow-workspaces] [--allow-registry-aliases] [--member-manifest <rel>=<file>]... [--arg <package-arg>]... [--manifest <file>] [--lockfile <file>] [--npmrc <file>] [--config <effective-config.json>] [--registries <registries.json>]\n" +
	"       safe-core project-admit --classify < NUL-separated-specs"

// projectAdmit checks that every source a command names is a registry package,
// as npm classifies it (see projectlane.Admit), and that the registry rules
// hold for every package name found. The document is printed whatever it says;
// exit 3 is an input that cannot be read, never an admission.
//
// --classify reads NUL-separated spellings on stdin and prints how each is
// classified as a dependency spec ("spec") and as a command argument ("arg"),
// and the package it names as the target of an alias, `npm:` before it
// ("alias_target", "" when the admission does not take it):
// the table tests/live/npm_spec_oracle.sh compares with npm's own classifier.
func projectAdmit(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var in projectlane.AdmitInput
	classify := false
	privateOrigins := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--classify":
			classify = true
		case "--registries-only":
			in.RegistriesOnly = true
		case "--allow-workspaces":
			in.AllowWorkspaces = true
		case "--allow-registry-aliases":
			in.AllowRegistryAliases = true
		case "--private-origins":
			privateOrigins = true
		case "--arg", "--manifest", "--lockfile", "--config", "--registries", "--npmrc", "--member-manifest":
			if i+1 >= len(args) || args[i+1] == "" {
				fmt.Fprintln(stderr, projectAdmitUsage)
				return 2
			}
			value := args[i+1]
			i++
			switch args[i-1] {
			case "--arg":
				in.Args = append(in.Args, value)
			case "--manifest":
				in.ManifestFile = value
			case "--lockfile":
				in.LockfileFile = value
			case "--config":
				in.ConfigFile = value
			case "--registries":
				if in.RegistriesFile != "" {
					fmt.Fprintln(stderr, projectAdmitUsage)
					return 2
				}
				in.RegistriesFile = value
			case "--npmrc":
				in.NpmrcFile = value
			case "--member-manifest":
				rel, file, ok := strings.Cut(value, "=")
				if !ok || rel == "" || file == "" {
					fmt.Fprintln(stderr, projectAdmitUsage)
					return 2
				}
				in.MemberManifests = append(in.MemberManifests, projectlane.MemberManifest{Rel: rel, File: file})
			}
		default:
			fmt.Fprintln(stderr, projectAdmitUsage)
			return 2
		}
	}
	if classify {
		raw, err := io.ReadAll(stdin)
		if err != nil {
			fmt.Fprintf(stderr, "safe-core: project-admit: read: %v\n", err)
			return 3
		}
		type row struct {
			Raw   string `json:"raw"`
			Spec  string `json:"spec"`
			Arg   string `json:"arg"`
			Exact bool   `json:"exact"`
			Name  bool   `json:"name"`
			Key   bool   `json:"override_key"`
			Alias string `json:"alias_target"`
		}
		rows := []row{}
		for _, text := range strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00") {
			argClass, _, _ := projectlane.ClassifyArg(text)
			keyClass, keyName, _ := projectlane.ClassifyArg(text)
			alias, _ := projectlane.AliasTargetOf("npm:" + text)
			rows = append(rows, row{text, projectlane.ClassifySpec(text), argClass, projectlane.ExactArg(text),
				projectlane.ValidPackageName(text), keyName != "" && projectlane.IsRegistry(keyClass), alias.Name})
		}
		return printJSON(stdout, "project-admit", stderr, rows)
	}
	if privateOrigins {
		var code int
		in.Private, code = loadPrivateOrigins(stderr)
		if code != 0 {
			return code
		}
	}
	result, err := projectlane.Admit(in)
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: project-admit: %v\n", err)
		var lockErr *projectlane.LockfileError
		if errors.As(err, &lockErr) {
			// a lockfile that cannot be read: missing evidence, apart from an input that cannot be read
			return 4
		}
		return 3
	}
	return printJSON(stdout, "project-admit", stderr, result)
}

const projectFilterLockfileUsage = "safe-core: usage: safe-core project-filter-lockfile --private-origins --lock <file> [--manifest <file>] --out-dir <dir>"

func projectFilterLockfile(args []string, stdout, stderr io.Writer) int {
	var lockPath, manifestPath, outDir string
	privateOrigins := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--private-origins":
			privateOrigins = true
		case "--lock":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, projectFilterLockfileUsage)
				return 2
			}
			i++
			lockPath = args[i]
		case "--manifest":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, projectFilterLockfileUsage)
				return 2
			}
			i++
			manifestPath = args[i]
		case "--out-dir":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, projectFilterLockfileUsage)
				return 2
			}
			i++
			outDir = args[i]
		default:
			fmt.Fprintln(stderr, projectFilterLockfileUsage)
			return 2
		}
	}
	if lockPath == "" || outDir == "" {
		fmt.Fprintln(stderr, projectFilterLockfileUsage)
		return 2
	}
	var priv *privtrust.View
	if privateOrigins {
		var code int
		priv, code = loadPrivateOrigins(stderr)
		if code != 0 {
			return code
		}
	}
	res, err := projectlane.FilterForScan(lockPath, manifestPath, outDir, priv)
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: project-filter-lockfile: %v\n", err)
		return 3
	}
	return printJSON(stdout, "project-filter-lockfile", stderr, res)
}
