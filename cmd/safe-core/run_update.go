package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runprobe"
	"github.com/superbiche/safe/internal/runstore"
)

// Never accept a caller's answer, pre-reviewed row or registry hash.
// The shell's interactive label describes stdout, not authority to grant.
func updateHost(r roots.Roots, args []string, stdin io.Reader, stderr io.Writer, interactive bool, timeout time.Duration) int {
	if !operatorTerminal(stdin, os.Getenv) {
		fmt.Fprintln(stderr, runError+"BLOCKED: host-allow update requires an interactive operator terminal")
		fmt.Fprintln(stderr, runError+"  ask the operator to run: safe run host-allow update "+args[0])
		fmt.Fprintln(stderr, runError+"  agent contract: safe explain")
		return 102
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		fmt.Fprintln(stderr, runError+"cannot open the operator terminal for host-allow update")
		return 102
	}
	defer tty.Close()
	display := stderr
	if !terminalFile(stderr) {
		display = io.MultiWriter(tty, stderr)
	}
	if len(args) != 1 {
		fmt.Fprintln(display, runError+"usage: safe run host-allow update <pkg>@<new-version>")
		return 1
	}
	return reviewHostUpdate(r, args[0], tty, tty, display, interactive, timeout, runprobe.HostAudit, runprobe.VersionDocument)
}

func reviewHostUpdate(r roots.Roots, spec string, tty io.Reader, prompt, display io.Writer, interactive bool, timeout time.Duration,
	audit func(roots.Roots, string, string, time.Duration) (string, int), fetch func(roots.Roots, string, string, string) ([]byte, error)) int {
	fail := func(message string) int { fmt.Fprintln(display, runError+message); return 1 }
	config := r.Config + "/run"
	file := config + "/host-allow.json"
	raw, err := jsonfile.ReadRegular(file)
	if err != nil {
		return fail("cannot read " + file + "; check the host-allow store and retry")
	}
	u, err := runstore.ReviewHostUpdate(raw, spec)
	switch {
	case errors.Is(err, runstore.ErrHostMissing):
		return fail(spec[:strings.LastIndexByte(spec, '@')] + " not in host-allow")
	case errors.Is(err, runstore.ErrHostName):
		return fail("host-allow update requires a valid package name and an exact version")
	case err != nil:
		return fail("cannot review the existing pin; check " + file + " and retry")
	}
	name := u.Name
	if u.Registry == "npm" {
		name = strings.ToLower(name)
	}
	public := func() bool { return publicGrant(config, u.Registry, name) }
	private := name + " is private or could not be checked against private-registry trust; not granted"
	confirm := func(message string) bool {
		if n, err := io.WriteString(prompt, message); err != nil || n != len(message) {
			return false
		}
		reply, ok := gateReply(tty)
		return ok && (reply == "y" || reply == "Y")
	}
	if !confirm(runWarning + "update " + u.Name + " from " + u.Previous + " to " + u.Version + "? [y/N] ") {
		return fail("aborted")
	}
	if !public() {
		return fail(private)
	}
	target := name + "@" + u.Version
	status, code := audit(r, target, u.Registry, timeout)
	warning, ask := grantPreflight("update host-allow", u.Registry, target, status, code)
	if warning != "" {
		if n, err := io.WriteString(display, warning); err != nil || n != len(warning) {
			return 102
		}
	}
	if ask && !confirm(runWarning+"update host-allow anyway? [y/N] ") {
		return fail("aborted")
	}
	if !public() {
		return fail(private)
	}
	document, err := fetch(r, u.Registry, name, u.Version)
	sha, verify := u.RegistryIntegrity(document)
	if err != nil || verify != nil {
		return fail("could not verify " + target + " against the registry (unknown version, invalid response or registry unreachable) — retry when the registry is reachable")
	}
	zone, err := systemZone()
	if err != nil {
		return fail("cannot date host-allow update")
	}
	var count int
	var logged bool
	privatePolicy := errors.New(private)
	err = jsonfile.EditSnapshotThen(file, func(snapshot []byte) (any, error) {
		if !public() {
			return nil, privatePolicy
		}
		edit, err := u.Apply(snapshot, sha, time.Now().In(zone).Format(time.DateOnly))
		count = edit.Count
		return edit.Document, err
	}, func() { logged = logHostWrite(r, u.Name+"@"+u.Version, "update", count, interactive, display) })
	switch {
	case errors.Is(err, privatePolicy):
		return fail(private)
	case errors.Is(err, jsonfile.ErrBusy):
		fmt.Fprintln(display, runWarning+"host-allow: another writer is running (lock timeout after 10s); wait for it to finish and retry")
		return 1
	case err != nil:
		return fail("cannot update host-allow; check " + file + " for changes and retry with matching safe-run and safe-core")
	case !logged:
		return fail("host-allow changed locally; check the audit log and pin before refreshing any signed export")
	}
	fmt.Fprintln(display, runInfo+"updated "+u.Name+"@"+u.Version+" in host-allow")
	return 0
}
