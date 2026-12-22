package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/runstore"
	"github.com/superbiche/safe/internal/strictjson"
)

// Run the same command as the static CLI. Keep export bytes inside the
// receipt until the presenter has both the complete response and exit code.
func runTransfer(args []string, stdin io.Reader, out, stderr io.Writer) int {
	if len(args) < 2 || (args[0] != "init" && args[0] != "skip") {
		return 2
	}
	verb := args[1]
	argv := append([]string{"host-allow"}, args[1:]...)
	switch verb {
	case "export", "private-export":
		if len(args) != 2 {
			return 2
		}
		if verb == "private-export" {
			argv = []string{"private-registry", "export"}
		}
	case "import":
		if len(args) < 3 {
			return 2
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
	if args[0] == "skip" {
		argv = append([]string{"--no-init"}, argv...)
	}
	var body bytes.Buffer
	rc := nativeRunWithTimeout(argv, stdin, &body, stderr, 90*time.Second)
	if rc != 0 && rc != 1 && rc != 102 {
		return rc
	}
	return writeToolFields(out, []string{"run-transfer/1", verb, strconv.Itoa(rc), body.String(), fmt.Sprintf("%x", sha256.Sum256(body.Bytes()))})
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
