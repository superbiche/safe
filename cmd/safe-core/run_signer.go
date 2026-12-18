package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/superbiche/safe/internal/gpgstatus"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/runprobe"
)

func nativeSigner(r roots.Roots, action, fingerprint string, stdin io.Reader, stderr io.Writer) int {
	if !gpgstatus.ValidFingerprint(fingerprint) {
		fmt.Fprintln(stderr, runError+"use the full primary-key fingerprint (40 or 64 hexadecimal characters)")
		return 1
	}
	fp := strings.ToUpper(fingerprint)
	if !operatorTerminal(stdin, os.Getenv) {
		fmt.Fprintf(stderr, runError+"BLOCKED: host-allow follow-signer %s requires an interactive operator terminal\n", action)
		fmt.Fprintf(stderr, runError+"  ask the operator to run: safe run host-allow follow-signer %s %s\n", action, fp)
		fmt.Fprintln(stderr, runError+"  agent contract: safe explain")
		return 102
	}
	return editSigner(r, action, fp, stderr)
}

// Verification can take time. Take the same lock as link and unlink only
// afterwards and derive the edit from the configuration then on disk.
func editSigner(r roots.Roots, action, fp string, stderr io.Writer) int {
	dir := r.Config + "/run"
	file := dir + "/config.json"
	if action == "add" {
		if _, err := pinnedSigners(dir); err != nil {
			fmt.Fprintln(stderr, runError+"malformed follow config; repair "+file+" at an operator terminal")
			return 1
		}
		if primary, verified := runprobe.LocalPrimary(r, fp); !verified {
			if primary != "" {
				fmt.Fprintf(stderr, runError+"subkey fingerprint %s belongs to primary key %s; use the primary fingerprint with follow-signer add (subkeys are refused)\n", fp, primary)
			} else {
				fmt.Fprintln(stderr, runError+"primary public key unavailable, revoked or expired; import the operator's public key into GPG, verify its full fingerprint, then retry follow-signer add")
			}
			return 1
		}
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		fmt.Fprintln(stderr, runError+"cannot create "+dir)
		return 1
	}
	err := jsonfile.WithRegularLock(file, func() error {
		prior, err := jsonfile.ReadRegular(file)
		snapshot := prior
		if errors.Is(err, os.ErrNotExist) {
			if _, e := os.Lstat(file); !errors.Is(e, os.ErrNotExist) {
				return err
			}
			snapshot = []byte("{}")
		} else if err != nil {
			return err
		}
		cfg, err := runconfig.EditSigners(snapshot, action, fp)
		if err != nil {
			return err
		}
		raw, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return err
		}
		return jsonfile.ReplaceSnapshot(file, prior, append(raw, '\n'))
	})
	if errors.Is(err, jsonfile.ErrBusy) {
		fmt.Fprintln(stderr, runError+"another runner configuration writer is busy; retry the command")
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, runError+"cannot update follow signers; check "+file+" and its lock at an operator terminal")
		return 1
	}
	fmt.Fprintf(stderr, runInfo+"follow-signer %s: %s\n", action, fp)
	return 0
}
