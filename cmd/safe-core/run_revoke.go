package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/runhistory"
	"github.com/superbiche/safe/internal/runstore"
)

// A revocation changes the local pin only. The signed generation must stay
// recorded so replaying the same statement cannot restore the removed pin.
// Keep the audit and digest ordered with other writers, then unlock before GPG.
func revokeHost(r roots.Roots, name string, interactive bool, stderr io.Writer) (committed bool, rc int) {
	file := r.Config + "/run/host-allow.json"
	if _, err := os.Lstat(file); os.IsNotExist(err) {
		fmt.Fprintln(stderr, runInfo+"host-allow is empty; nothing to remove")
		return false, 0
	}
	var edit runstore.Edit
	err := jsonfile.EditSnapshotThen(file, func(snapshot []byte) (any, error) {
		var err error
		edit, err = runstore.PrepareHost(snapshot, name, nil, nil)
		return edit.Document, err
	}, func() {
		reportRevocation(r, edit.Key, edit.Count, interactive, stderr)
	})
	switch {
	case err == nil:
		return true, 0
	case errors.Is(err, jsonfile.ErrBusy):
		fmt.Fprintln(stderr, runWarning+"host-allow: another writer is running (lock timeout after 10s); wait for it to finish and retry; operator recovery: inspect the writer or use host-allow import at a TTY")
	case errors.Is(err, runstore.ErrHostName):
		fmt.Fprintln(stderr, runError+"REJECTED: invalid package name: "+name)
	default:
		fmt.Fprintln(stderr, runError+"cannot update host-allow; check "+file+" and its lock for changes and retry with matching safe-run and safe-core")
	}
	return false, 1
}

func logHostWrite(r roots.Roots, key, op string, count int, interactive bool, stderr io.Writer) bool {
	return logHostEvent(r, key, "HOST_ALLOW_WRITE", fmt.Sprintf("op=%s entries=%d", op, count), interactive, stderr)
}

func logHostEvent(r roots.Roots, key, event, detail string, interactive bool, stderr io.Writer) bool {
	return logTrustEvent(r, "host-allow", key, event, detail, interactive, stderr)
}
func logTrustEvent(r roots.Roots, family, key, event, detail string, interactive bool, stderr io.Writer) bool {
	label := "non-tty"
	if interactive {
		label = "interactive"
	}
	log := r.Data + "/run/audit.log"
	zone, err := systemZone()
	if err != nil || runhistory.Append(log, "audit", []string{
		time.Now().In(zone).Format("2006-01-02T15:04:05-07:00"), family, key, "TRUST", label,
		event, detail,
	}) != nil {
		fmt.Fprintln(stderr, runError+"cannot confirm audit log append; check "+log+" and the installed safe-core")
		return false
	}
	return true
}

func reportRevocation(r roots.Roots, key string, count int, interactive bool, stderr io.Writer) {
	logHostWrite(r, key, "remove", count, interactive, stderr)
	fmt.Fprintln(stderr, runInfo+"removed "+key+" from host-allow")
	dropped, err := runhistory.Drop(context.Background(), r.Config+"/audit", key)
	if err != nil {
		fmt.Fprintln(stderr, runInfo+"digest: could not drop "+key+"; the digest is stale until: safe run host-allow review --digest")
	} else if dropped {
		fmt.Fprintln(stderr, runInfo+"digest: dropped "+key+" and recomputed counts")
	}
}

// Only a signing origin with an operator terminal refreshes the export.
func refreshHostExport(r roots.Roots, operator bool, stderr io.Writer, sign func() error) {
	file := r.Config + "/run/config.json"
	cfg, err := runconfig.Read(file)
	enabled, settingErr := cfg.Setting("auto-export")
	if err != nil || settingErr != nil {
		fmt.Fprintln(stderr, runWarning+"could not read follow.auto_export; check "+file+" and refresh the signed export manually")
		return
	}
	if enabled != "true" {
		return
	}
	short, err := shortHost()
	if err != nil || short == "" || strings.Contains(short, "/") {
		return
	}
	dest := r.Home + "/Sync/state/safe/host-allow." + short + ".json"
	if info, err := os.Stat(dest); err != nil || !info.Mode().IsRegular() {
		return
	}
	const recovery = "; followers keep the previous grants until you run: safe run host-allow export --sign"
	if !operator {
		fmt.Fprintln(stderr, runWarning+"host-allow changed, but the signed export "+dest+" was not refreshed (no operator terminal)"+recovery)
		return
	}
	fmt.Fprintln(stderr, runInfo+"republishing the signed export for followers")
	if sign() != nil {
		fmt.Fprintln(stderr, runWarning+"host-allow changed, but the signed export was not refreshed"+recovery)
	}
}
