package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/runconfig"
)

func writeSignerConfig(w io.Writer, cfg runconfig.Config) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(cfg)
}

// Settings and limits have separate replies. Never emit a partial reading
// or copy an unrelated part of the config into a diagnostic.
func runConfig(args []string, in io.Reader, out io.Writer) int {
	if len(args) == 1 && args[0] == "signers" {
		fields, ok := toolFields(in)
		if !ok || len(fields) != 1 {
			return 3
		}
		signers, err := runconfig.FollowSigners([]byte(fields[0]))
		if err != nil {
			return 1
		}
		body, err := json.Marshal(signers)
		if err != nil {
			return 3
		}
		return writeToolFields(out, []string{"signers", string(body)})
	}
	if len(args) == 3 && args[0] == "sandbox" {
		return runSandboxStore(args[1], args[2], in, out)
	}
	if len(args) != 3 || !filepath.IsAbs(args[1]) {
		return 2
	}
	switch args[0] {
	case "signer-edit":
		if args[2] != "add" && args[2] != "remove" {
			return 2
		}
		fields, ok := toolFields(in)
		if !ok || len(fields) != 1 {
			return 3
		}
		raw, err := readReportFile(filepath.Join(args[1], "snapshot"))
		if err != nil {
			return 3
		}
		next, err := runconfig.EditSigners(raw, args[2], fields[0])
		if err != nil {
			return 1
		}
		err = writeReportFile(filepath.Join(args[1], "candidate"), func(w io.Writer) error {
			return writeSignerConfig(w, next)
		})
		if err != nil {
			return 3
		}
		return writeToolFields(out, []string{"signer-edit", args[2], fields[0]})
	case "edit":
		fields, ok := toolFields(in)
		if !ok || len(fields) != 2 || runconfig.EditRunner(args[1], args[2], fields[0], fields[1]) != nil {
			return 3
		}
		return writeToolFields(out, []string{"edited", args[2], fields[0]})
	case "verify-edit":
		fields, ok := toolFields(in)
		if !ok || len(fields) != 2 {
			return 3
		}
		r, err := loadRoots()
		if err != nil {
			return 3
		}
		file := r.Config + "/run/config.json"
		original, err := jsonfile.ReadRegular(file)
		if err != nil {
			return 3
		}
		proposal, err := readReportFile(args[1])
		if err != nil || runconfig.VerifyRunnerEdit(original, proposal, args[2], fields[0], fields[1]) != nil {
			return 3
		}
		return writeToolFields(out, []string{"verified-edit/1", args[2], fields[0], file,
			fmt.Sprintf("%x", sha256.Sum256(original)), fmt.Sprintf("%x", sha256.Sum256(proposal))})
	case "start", "verify":
		// The shell's snapshot must still match the record beside this
		// binary, both before the first write and after the writer exits.
		r, err := loadRoots()
		if err != nil || args[1] != r.Config+"/run" || args[2] != r.Data+"/run" {
			return 3
		}
		if args[0] == "start" {
			err = runconfig.Init(args[1], args[2])
		} else {
			err = runconfig.Verify(args[1], args[2])
		}
		if err != nil {
			return 3
		}
		return writeToolFields(out, []string{args[0], "ready", args[1], args[2]})
	case "init":
		// Older shells verify the files themselves after this reply.
		if !filepath.IsAbs(args[2]) {
			return 2
		}
		if runconfig.Init(args[1], args[2]) != nil {
			return 3
		}
		return writeToolFields(out, []string{"init", "ready"})
	case "setting", "limits":
	default:
		return 2
	}
	fields, _, code := configSelection(args)
	if code != 0 {
		return code
	}
	return writeToolFields(out, fields)
}

// Keep the original setting and limits frames readable by older runners.
func configSelection(args []string) ([]string, []runconfig.Limit, int) {
	if len(args) != 3 || (args[0] != "setting" && args[0] != "limits") || !filepath.IsAbs(args[1]) {
		return nil, nil, 2
	}
	config, err := runconfig.Read(args[1])
	if err != nil {
		return nil, nil, 3
	}
	reply := []string{args[0], args[2]}
	if args[0] == "setting" {
		value, err := config.Setting(args[2])
		if err != nil {
			return nil, nil, 3
		}
		return append(reply, value), nil, 0
	}
	n, err := strconv.Atoi(args[2])
	if err != nil || n < 1 || strconv.Itoa(n) != args[2] {
		return nil, nil, 2
	}
	limits, err := config.Limits(n)
	if err != nil {
		return nil, nil, 3
	}
	for _, l := range limits {
		reply = append(reply, l.Key, l.Input, l.Value)
	}
	return reply, limits, 0
}

// After the producer exits, re-read only the requested selection. A pair
// of internally consistent limit values can still disagree with the file.
// Keep paths selected from the file and signing selectors off argv.
func checkRunConfig(args []string, in io.Reader, out, stderr io.Writer) int {
	got, ok := toolFields(in)
	if !ok {
		return 3
	}
	want, limits, code := configSelection(args)
	if code != 0 {
		return code
	}
	if !slices.Equal(got, want) {
		return 3
	}
	warnSandboxLimits(limits, stderr)
	return writeToolFields(out, []string{"run-config-check/1", args[0], args[2]})
}

// Lookups take the store path. Edits take only a private directory with
// the locked snapshot. The shell checks the edit and publishes it.
func runSandboxStore(path, op string, in io.Reader, out io.Writer) int {
	if !filepath.IsAbs(path) || (op != "lookup" && op != "remember" && op != "refresh") {
		return 2
	}
	fields, ok := toolFields(in)
	if !ok || len(fields) == 0 || fields[0] == "" {
		return 3
	}
	name := fields[0]
	if op == "lookup" {
		if len(fields) != 1 {
			return 3
		}
		known, err := runconfig.SandboxKnown(path, name)
		if err != nil {
			return 3
		}
		return writeToolFields(out, []string{op, name, strconv.FormatBool(known)})
	}
	if len(fields) != 3 {
		return 3
	}
	cfg, err := runconfig.SandboxUse(filepath.Join(path, "store"), name, fields[1], fields[2], op == "remember")
	if err != nil {
		return 3
	}
	if writeReportFile(filepath.Join(path, "candidate"), func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(cfg)
	}) != nil {
		return 3
	}
	return writeToolFields(out, []string{op, name, "prepared"})
}
