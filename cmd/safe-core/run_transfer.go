package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/runstore"
	"github.com/superbiche/safe/internal/strictjson"
)

// Run the same command as the static CLI. Keep export bytes inside the
// receipt until the presenter has both the complete response and exit code.
func runTransfer(args []string, stdin io.Reader, out, stderr io.Writer) int {
	if len(args) < 2 {
		return 2
	}
	// Older cores reject the new startup selector before running a writer.
	// Keep the original selectors for older shells and unsigned exports.
	header := "run-transfer/1"
	switch args[0] {
	case "init", "skip":
	case "checked-init", "checked-skip":
		header = "run-transfer/2"
	default:
		return 2
	}
	verb := args[1]
	argv := append([]string{"host-allow"}, args[1:]...)
	switch verb {
	case "export", "private-export":
		if len(args) != 2 || header != "run-transfer/1" {
			return 2
		}
		if verb == "private-export" {
			argv = []string{"private-registry", "export"}
		}
	case "import", "import-preview":
		if len(args) < 3 || (verb == "import-preview" && header == "run-transfer/1") {
			return 2
		}
		if header == "run-transfer/2" {
			roles, ok := runcli.TrustOptions("host-allow:import", args[2:])
			if !ok || slices.Contains(roles, "--dry-run") != (verb == "import-preview") {
				return 2
			}
			argv[1] = "import"
		}
	case "signer-add", "signer-remove":
		if len(args) != 3 {
			return 2
		}
		argv = []string{"host-allow", "follow-signer", verb[len("signer-"):], args[2]}
	case "sign", "private-sign", "follow", "preview", "private-follow", "private-preview":
		// Bind the receipt to the operation, including the distinction
		// between a preview and an apply. A directory is always one value.
		if len(args) != 3 || args[2] == "" {
			return 2
		}
		family := "host-allow"
		if verb == "private-sign" || verb == "private-follow" || verb == "private-preview" {
			family = "private-registry"
		}
		if verb == "sign" || verb == "private-sign" {
			argv = []string{family, "export", "--sign", "--out", args[2]}
		} else {
			argv = []string{family, "follow", "--from", args[2]}
			if verb == "preview" || verb == "private-preview" {
				argv = append(argv, "--dry-run")
			}
		}
	default:
		return 2
	}
	if args[0] == "skip" || args[0] == "checked-skip" {
		argv = append([]string{"--no-init"}, argv...)
	}
	var body bytes.Buffer
	rc := nativeRunWithTimeout(argv, stdin, &body, stderr, 90*time.Second)
	if rc != 0 && rc != 1 && rc != 102 {
		return rc
	}
	return writeToolFields(out, []string{header, verb, strconv.Itoa(rc), body.String(), fmt.Sprintf("%x", sha256.Sum256(body.Bytes()))})
}

// checkRunTransfer sees only the completed producer reply and its exit
// status. The command may already have committed. Never invoke it here.
func checkRunTransfer(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 1 {
		return 2
	}
	verb := args[0]
	var operator bool
	switch verb {
	case "import", "sign", "private-sign", "signer-add", "signer-remove":
		operator = true
	case "import-preview", "follow", "preview", "private-follow", "private-preview":
	default:
		return 2
	}
	f, ok := toolFields(in)
	if !ok || len(f) != 7 || f[0] != "run-transfer/2" || f[1] != verb ||
		f[3] != "" || f[4] != fmt.Sprintf("%x", sha256.Sum256(nil)) ||
		f[5] != "end" || f[6] != "rc=0" {
		return 3
	}
	code := f[2]
	if code != "0" && code != "1" && !(operator && code == "102") {
		return 3
	}
	return writeToolFields(out, []string{"run-transfer-check/1", verb, code})
}

// Check the completed transfer without reopening stores or re-encoding JSON.
func validExport(verb, code, body, digest string) bool {
	raw := []byte(body)
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != digest {
		return false
	}
	if code != "0" {
		return code == "1" && body == ""
	}
	switch verb {
	case "export":
		return runstore.ValidHostExport(raw)
	case "private-export":
		doc, err := strictjson.ParseObject(raw)
		if err != nil || !utf8.Valid(raw) || len(doc) != 4 {
			return false
		}
		var schema, host, stamp string
		if json.Unmarshal(doc["schema"], &schema) != nil || schema != privtrust.StatementSchema ||
			json.Unmarshal(doc["host"], &host) != nil || !privtrust.ValidHost(host) ||
			json.Unmarshal(doc["exported_at"], &stamp) != nil {
			return false
		}
		_, err = time.Parse(time.RFC3339, stamp)
		regs := doc["registries"]
		return err == nil && len(regs) != 0 && regs[0] == '{'
	}
	return false
}
