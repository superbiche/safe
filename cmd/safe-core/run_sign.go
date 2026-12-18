package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/runprobe"
	"github.com/superbiche/safe/internal/runstore"
)

func shortHost() (string, error) {
	name, err := os.Hostname()
	host, _, _ := strings.Cut(name, ".")
	if err != nil || host == "" {
		return "", os.ErrInvalid
	}
	return host, nil
}

// Explicit signing and an automatic refresh both require an operator.
// Neither accepts a caller-supplied payload or origin.
func nativeHostSign(r roots.Roots, dir string, stdin io.Reader, stderr io.Writer) int {
	if !operatorTerminal(stdin, os.Getenv) {
		fmt.Fprintln(stderr, runError+"BLOCKED: host-allow export --sign requires an interactive operator terminal")
		return 102
	}
	host, err := shortHost()
	if err != nil {
		fmt.Fprintln(stderr, runError+"invalid short hostname")
		return 1
	}
	if dir == "" {
		dir = r.Home + "/Sync/state/safe"
	}
	return signLocalExport(r, dir, host, r.Home+"/.gnupg", stderr)
}

func signLocalExport(r roots.Roots, dir, host, keyring string, stderr io.Writer) int {
	var portable bytes.Buffer
	if nativeHostExport(r.Config+"/run", &portable, stderr) != 0 {
		return 1
	}
	raw, err := runstore.SignedHostExport(portable.Bytes(), host, time.Now().Format(time.RFC3339))
	var doc bytes.Buffer
	if err != nil || json.Indent(&doc, raw, "", "  ") != nil {
		fmt.Fprintln(stderr, runError+"cannot prepare the signed export; check the hostname and stores")
		return 1
	}
	doc.WriteByte('\n')
	var counts struct {
		Installs []json.RawMessage `json:"install_allowances"`
		Closures []json.RawMessage `json:"closure_allowances"`
	}
	if json.Unmarshal(raw, &counts) != nil {
		return 1
	}
	fmt.Fprintf(stderr, runInfo+"signed statement carries %d install allowance(s) (exact versions safe allowed to install here) and %d closure confirmation(s) (a follower's project lane uses each for the advisories or the wait answered, nothing else)\n", len(counts.Installs), len(counts.Closures))
	return publishExport(r, dir, "host-allow", host, keyring, doc.Bytes(), stderr)
}

// The two statement families share key selection, signing and publication.
// The bytes passed to GPG are the bytes written and checked after both renames.
func publishExport(r roots.Roots, dir, kind, host, keyring string, document []byte, stderr io.Writer) int {
	cfg, err := runconfig.Read(r.Config + "/run/config.json")
	key, keyErr := cfg.Setting("signing-key")
	if err != nil || keyErr != nil {
		fmt.Fprintln(stderr, runError+"cannot read follow.signing_key; check the runner configuration")
		return 1
	}
	sig, err := runprobe.SignExport(r, keyring, key, document)
	if err != nil {
		fmt.Fprintln(stderr, runError+"could not sign export; check follow.signing_key or the default GPG key and retry at an operator terminal")
		return 1
	}
	dest := dir + "/" + kind + "." + host + ".json"
	if os.MkdirAll(dir, 0700) != nil || runstore.PublishSigned(context.Background(), dir, kind, host, document, sig) != nil {
		fmt.Fprintln(stderr, runError+"could not publish "+dest+" and its signature; check both paths and retry at an operator terminal")
		return 1
	}
	for path, want := range map[string][]byte{dest: document, dest + ".asc": sig} {
		got, err := jsonfile.ReadRegular(path)
		info, statErr := os.Lstat(path)
		if err != nil || statErr != nil || !info.Mode().IsRegular() || !bytes.Equal(got, want) {
			fmt.Fprintln(stderr, runError+"cannot confirm signed export; check for concurrent exports and retry at an operator terminal")
			return 1
		}
	}
	fmt.Fprintln(stderr, runInfo+"signed export: "+dest+" (signature: "+dest+".asc)")
	return 0
}
