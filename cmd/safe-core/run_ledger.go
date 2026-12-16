package main

import (
	"io"
	"path/filepath"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/runstore"
)

// The shell holds the host lock during a real read and supplies the same
// private snapshot to both readers. Only a transition and prior stamp leave.
func runFollowLedger(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 3 {
		return 2
	}
	raw, err := io.ReadAll(in)
	if err != nil {
		return 3
	}
	g, err := runstore.SelectGeneration(raw, args[0], args[1], args[2])
	if err != nil {
		return 1
	}
	return writeToolFields(out, []string{"follow-ledger", args[0], args[1], args[2], g.Action, g.Prior})
}

// Collection inputs and the patch stay on pipes, independent of ARG_MAX.
// The shell validates the full patch before publishing under the host lock.
func runFollowEdit(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 2 {
		return 2
	}
	switch args[0] {
	case "reset", "apply", "refuse", "snapshot":
	default:
		return 2
	}
	f, ok := toolFields(in)
	if !ok || len(f) < 3 {
		return 3
	}
	edit, err := runstore.PrepareLedgerEdit([]byte(f[0]), args[1], f[1], f[2], args[0], f[3:])
	if err != nil {
		return 1
	}
	return writeToolFields(out, []string{"follow-edit", args[0], args[1], string(edit)})
}

// No file paths or live store access. The caller checks both the decision
// and the entire row before it can mark an identity or publish a local pin.
func runFollowPin(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 2 {
		return 2
	}
	f, ok := toolFields(in)
	if !ok || len(f) != 4 {
		return 3
	}
	plan, err := runstore.PrepareFollowPin(args[0], args[1], f[0], []byte(f[1]), []byte(f[2]), []byte(f[3]))
	if err != nil {
		return 1
	}
	refused := "0"
	if plan.Refused {
		refused = "1"
	}
	return writeToolFields(out, []string{"follow-pin", args[0], args[1], plan.Action, plan.PriorGeneration, refused, string(plan.Row), plan.Identity})
}

// One frame per generation. No store paths, registry requests or writer lock.
func runFollowCollect(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 2 {
		return 2
	}
	const width = 8
	fields, ok := toolFields(in)
	if !ok || len(fields)%width != 0 {
		return 3
	}
	rows := make([]runstore.FollowObservation, 0, len(fields)/width)
	for len(fields) > 0 {
		rows = append(rows, runstore.FollowObservation{
			Name: fields[0], Version: fields[1], Ecosystem: fields[2], SHA: fields[3],
			Added: fields[4], Override: fields[5], Local: fields[6], RegistrySHA: fields[7],
		})
		fields = fields[width:]
	}
	doc, err := runstore.CollectFollow(args[0], args[1], rows)
	if err != nil {
		return 1
	}
	return writeToolFields(out, []string{"follow-collect", args[0], args[1], string(doc)})
}

func runFollowReport(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 2 || (args[1] != "preview" && args[1] != "committed") {
		return 2
	}
	f, ok := toolFields(in)
	if !ok || len(f) != 2 {
		return 3
	}
	body, err := runstore.FollowReport(args[0], []byte(f[0]), []byte(f[1]), args[1] == "preview")
	if err != nil {
		return 1
	}
	return writeToolFields(out, []string{"follow-report", args[0], args[1], body})
}

// The caller holds the shared host lock. It supplies both the exact bytes
// observed and the checked replacement, including any final newlines.
func runFollowPublish(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 3 || !filepath.IsAbs(args[0]) || filepath.Base(args[0]) != "follow-state.json" {
		return 2
	}
	f, ok := toolFields(in)
	if !ok || len(f) != 2 {
		return 3
	}
	doc := []byte(f[1])
	g, err := runstore.SelectGeneration(doc, args[1], args[2], "")
	if err != nil || g.Action != "current" {
		return 1
	}
	if err := jsonfile.ReplaceSnapshot(args[0], []byte(f[0]), doc); err != nil {
		return 1
	}
	return writeToolFields(out, []string{"follow-published", args[1], args[2]})
}
