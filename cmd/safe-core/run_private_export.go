package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/roots"
)

func nativePrivateExport(r roots.Roots, dir string, sign bool, stdin io.Reader, out, stderr io.Writer) int {
	if sign && !operatorTerminal(stdin, os.Getenv) {
		fmt.Fprintln(stderr, runError+"BLOCKED: private-registry export --sign requires an interactive operator terminal")
		return 102
	}
	host, err := shortHost()
	if err != nil || !privtrust.ValidHost(host) {
		fmt.Fprintln(stderr, runError+"invalid short hostname")
		return 1
	}
	if sign && dir == "" {
		dir = r.Home + "/Sync/state/safe"
	}
	return exportPrivatePolicy(r, dir, host, r.Home+"/.gnupg", out, stderr)
}

// An empty destination selects stdout. Only the local policy belongs in
// this statement, never a follower ledger, a package pin or manager config.
func exportPrivatePolicy(r roots.Roots, dir, host, keyring string, out, stderr io.Writer) int {
	zone, err := systemZone()
	if err != nil {
		fmt.Fprintln(stderr, runError+"cannot date the private registry export")
		return 1
	}
	stores := privtrust.Stores{Policy: r.Config + "/run/private-registries.json"}
	doc, err := privtrust.Export(stores, host, time.Now().In(zone).Format("2006-01-02T15:04:05-07:00"))
	if err != nil {
		fmt.Fprintln(stderr, runError+"cannot export local private registries; check "+stores.Policy+" and retry")
		return 1
	}
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	enc.SetEscapeHTML(false)
	if enc.Encode(doc) != nil {
		fmt.Fprintln(stderr, runError+"cannot encode the private registry export")
		return 1
	}
	if dir == "" {
		if _, err := raw.WriteTo(out); err != nil {
			fmt.Fprintln(stderr, runError+"cannot write the private registry export")
			return 1
		}
		return 0
	}
	if rc := publishExport(r, dir, "private-registries", host, keyring, raw.Bytes(), stderr); rc != 0 {
		return rc
	}
	dest := dir + "/private-registries." + host + ".json"
	if !logTrustEvent(r, "private-registry", "export", "PRIVATE_STATEMENT_PUBLISHED", "dest="+dest, true, stderr) {
		fmt.Fprintln(stderr, runError+"private registry statement already published; inspect the audit log before retrying")
		return 1
	}
	return 0
}
