package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"slices"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/runconfig"
)

// Never emit a partial reading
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
	if len(args) != 3 || !filepath.IsAbs(args[1]) {
		return 2
	}
	switch args[0] {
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
	case "setting":
		fields, err := settingFields(args[1], args[2])
		if err != nil {
			return 3
		}
		return writeToolFields(out, fields)
	default:
		return 2
	}
}

func settingFields(path, key string) ([]string, error) {
	config, err := runconfig.Read(path)
	if err != nil {
		return nil, err
	}
	value, err := config.Setting(key)
	if err != nil {
		return nil, err
	}
	return []string{"setting", key, value}, nil
}

// Wait for the producer to exit before reading the setting again.
// Keep selected paths and signing selectors off argv.
func checkRunConfig(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 3 || args[0] != "setting" || !filepath.IsAbs(args[1]) {
		return 2
	}
	got, ok := toolFields(in)
	if !ok {
		return 3
	}
	want, err := settingFields(args[1], args[2])
	if err != nil || !slices.Equal(got, want) {
		return 3
	}
	return writeToolFields(out, []string{"run-config-check/1", "setting", args[2]})
}
