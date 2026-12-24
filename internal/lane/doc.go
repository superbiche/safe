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
// A [Manager] brings what only it knows. npm's is internal/lane/npm. For
// another one:
//
//  1. Write a package next to it whose Run reads the command word and calls
//     [Do]. Every exported method of the manager is called by [Do], in the
//     order [Manager] gives them.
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
//  5. Admit and Publication say what is published, which files must be
//     unchanged, and which command installs the plan as it is.
//
// The plan is read by projectlane.LoadGraph, the installed tree is compared by
// projectlane.Bind, and both know npm's lockfile only. A manager with another
// lockfile needs its reader there first: a graph with an exact version, a
// source and a hash for each artifact, and a way to hold an installed tree to
// it. Without the second there is no publication, only a report. The paths the
// lane reads in both (a named package, a package whose scripts did not run)
// are node_modules paths for the same reason.
//
// Two rules bind every manager. A refusal says what stopped the command and
// what to do, and only one that carries a [Kind] can be answered away by the
// operator. And a failure of safe's own parts is said as one ([Broken],
// [Missing]), never as a finding about a package.
package lane
