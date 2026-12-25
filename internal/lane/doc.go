// Package lane judges the install commands of a project by what they
// introduce, and installs exactly what it judged.
//
// The package manager resolves a plan in a copy of the project, with scripts
// off and nothing installed. The lane compares the plan with the baseline (the
// committed lockfile, or one it judged before), reads the evidence about what
// is new, decides (package projectlane), asks the operator where an answer is
// theirs, and has the manager install that plan in a staging directory. The
// installed tree must be the judged one before it takes its place.
//
// A project is hostile until it is judged. Its files are read once, no link in
// it is followed, and nothing is written to it before publication. Another
// process can change it at any time: the lane works on its copy, holds a lock
// on the directory, and checks at the end that every file it started from is
// still the same.
//
// # What is common, and what a manager brings
//
// This package holds what must not differ from one manager to the next:
//
//   - the order of the steps (run.go), the lock, signals and the scratch
//     directory, and where safe keeps its files (storage.go);
//   - where a command goes that the lane cannot judge (route.go), with the
//     committed state of the project read through git (git.go);
//   - the baseline (baseline.go), the evidence (judge.go, socket.go), the
//     questions and what their answers cover (answers.go);
//   - the publication and its records (publish.go), the report of the scripts
//     that did not run (scripts.go), the last scan and the report document
//     (finish.go), and the words of all of it (report.go).
//
// A [Manager] brings what only it knows. npm's is internal/lane/npm,
// Composer's internal/lane/composer, Yarn's internal/lane/yarn, Go's
// internal/lane/golang, Cargo's internal/lane/cargo, uv's
// internal/lane/uv. For another one:
//
//  1. Write a package next to it whose Run reads the command word and calls
//     [Do]. Every exported method of the manager is called by [Do], in the
//     order [Manager] gives them. [Before] puts it in front of the tool's
//     ordinary gate, where the gates are wired (cmd/safe-core).
//  2. Route refuses what would make the manager read or write a place of the
//     caller's choice before anything is judged, finds the caller's own
//     manager once, by absolute path, and builds its environment from nothing.
//     It sets r.Project, then calls r.Prepare and r.OpenScratch.
//  3. Read copies the project's inputs, checks every lockfile the manager may
//     read before the manager runs, and calls r.ChooseBaseline. It hands each
//     shape the lane cannot judge to r.Collect, sets r.Policy, and ends with
//     r.Decide.
//  4. Resolve runs the manager in a copy and fills r.Plan. Child is the way to
//     run it: a signal then ends it and everything it started.
//  5. Graph reads that plan, and the lockfiles it is compared with.
//  6. Admit and Publication say what is published, which files must be
//     unchanged, and which command installs the plan as it is. A [Finisher]
//     then does what is left in the project.
//  7. Again words a command that asks for other versions, for a refusal to
//     propose (candidates.go). Releases has a List then: the versions that
//     exist.
//
// # How a manager supplies its plan
//
// Graph turns a lockfile into the graph the lane judges, by a call to
// projectlane.NewGraph with one projectlane.Artifact for each package: name,
// exact version, source, hash, registry, its place in the installed tree, who
// names it, what it needs, and whether it is a development dependency. The ecosystem it names
// is a row of projectlane's table (ecosystem.go): the grammar of a name, a
// version and a hash, the public registry, and the auditor's own names. Five
// things to know:
//
//   - Registry is what the manager established, not what the lockfile hopes.
//     Public advisories, publish times and standing acceptances apply to an
//     artifact of the ecosystem's public registry only. One the manager cannot
//     hold to its registry gets a reason in Unbound, and the plan is refused.
//   - Hash is part of what an artifact is. Where the manager keeps no digest, it
//     is the immutable reference in its place, and the tree check says what
//     that leaves unproved.
//   - Path is one place for one artifact. A named package is found by NamedBy,
//     so the path needs no form of its own.
//   - r.Plan.Roots holds the versions as the lockfile writes them.
//   - A package that no public record speaks for (a branch, another
//     repository, a directory of the project) is refused or takes the one-shot
//     route, unless the manager can hold it to its source: it then says so in
//     Unattested, and in Established whether the project already takes it from
//     there. The report names it, and a new one is missing evidence. Its name
//     goes to no public service: a manager whose lockfile has such names gives
//     the project scan one without them (ForScan, finish.go).
//
// Every request to the auditor carries the ecosystem, and Releases says how
// the registry publishes its dates (releases.Registry).
//
// Publication returns a projectlane.BindRequest with a TreeLayout: the name of
// the directory the manager installs in, the members with a tree of their own,
// the lockfiles that must not be there, the entries of the project the install
// reads, and Check, which compares what was installed with the plan. The
// transaction publishes the very directories it gave to Check, and only on a
// report without a problem. A manager that installs nothing in the project
// sets r.Plan.LockOnly: the judged files are published alone. A file the
// install itself writes next to the tree has no way to the project yet.
//
// A manager whose packages go to a cache that every project shares (Go, Cargo)
// is an [Elsewhere]: Install fetches what is new and holds it to the plan, and
// the project gets the judged files alone. When the plan takes more than one
// file, [Several] makes one document of them. Its builds run all day, so it
// keeps what was judged ([Judged]) and starts them without the lane when
// nothing changed.
//
// npm's own reader (projectlane.LoadGraph) and check are older than this
// interface and stay as they are: a nil Layout is npm's.
//
// Two rules bind every manager. A refusal says what stopped the command and
// what to do, and only one that carries a [Kind] can be answered away by the
// operator. And a failure of safe's own parts is said as one ([Broken],
// [Missing]), never as a finding about a package.
package lane
