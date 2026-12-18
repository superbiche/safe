package main

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/runhistory"
	"github.com/superbiche/safe/internal/runprobe"
	"github.com/superbiche/safe/internal/runstore"
)

func pinnedSigners(config string) ([]string, error) {
	cfg, err := runconfig.Read(config + "/config.json")
	if err != nil {
		return nil, err
	}
	return cfg.FollowSigners()
}

func nativeFollow(r roots.Roots, dir string, privateOnly, preview, interactive bool, stderr io.Writer) int {
	host, err := shortHost()
	if err != nil {
		fmt.Fprintln(stderr, runError+"invalid short hostname")
		return 1
	}
	if dir == "" {
		dir = r.Home + "/Sync/state/safe"
	}
	entries, err := os.ReadDir(dir)
	if privateOnly && os.IsNotExist(err) {
		fmt.Fprintf(stderr, runInfo+"private-registry follow: nothing to do (%s absent)\n", dir)
		return 0
	}
	if err != nil && !os.IsNotExist(err) {
		fmt.Fprintln(stderr, runError+"cannot read follow directory; check permissions or choose another directory with --from")
		return 1
	}
	config := r.Config + "/run"
	signers, err := pinnedSigners(config)
	if err != nil {
		signers = nil
	}
	pinned := func(primary string) bool {
		current, err := pinnedSigners(config)
		return err == nil && slices.Contains(signers, primary) && slices.Contains(current, primary)
	}
	zone, err := systemZone()
	if err != nil {
		fmt.Fprintln(stderr, runError+"cannot date follow")
		return 1
	}
	follower := runstore.Follower{
		Dir: config, Today: time.Now().In(zone).Format(time.DateOnly), Preview: preview, Report: stderr, Pinned: pinned,
		Public: func(eco, name string) bool { return publicGrant(config, eco, name) },
		Lookup: func(eco, name, version string) ([]byte, error) {
			return runprobe.VersionDocument(r, eco, name, version)
		},
		Committed: func(id, old, origin, stamp string, count int) {
			logHostWrite(r, id, "follow", count, interactive, stderr)
			if old != "" {
				_, version, _ := strings.Cut(strings.TrimPrefix(id, "@"), "@")
				logTrustEvent(r, "host-allow-follow", id, "REPLACED", "old_pin=@"+old+" new_pin=@"+version+" origin_host="+origin+" generation="+stamp, interactive, stderr)
			}
		},
	}
	var keys *runprobe.Keyring
	status := 0
	// Match the public command: attempt both families even on partial failure.
	for _, kind := range []string{"host-allow", "private-registry"} {
		if privateOnly && kind == "host-allow" {
			continue
		}
		prefix := kind + "."
		if kind == "private-registry" {
			prefix = "private-registries."
		}
		var events []string
		for _, entry := range entries {
			name := entry.Name()
			origin, ok := strings.CutPrefix(name, prefix)
			if !ok {
				continue
			}
			origin, ok = strings.CutSuffix(origin, ".json")
			if !ok || origin == host {
				continue
			}
			if !privtrust.ValidHost(origin) {
				fmt.Fprintf(stderr, runWarning+"WARN %s follow: invalid origin in %q\n", kind, name)
				events = append(events, "failed")
				continue
			}
			if keys == nil {
				keys, err = runprobe.NewKeyring(r, signers)
				if err != nil {
					fmt.Fprintln(stderr, runError+"cannot stage the verification keyring; check the cache and retry")
					return 1
				}
				defer keys.Close()
			}
			path := dir + "/" + name
			doc, docErr := jsonfile.ReadRegular(path)
			sig, sigErr := jsonfile.ReadRegular(path + ".asc")
			signer := ""
			if docErr == nil && sigErr == nil {
				signer = keys.Verify(doc, sig)
			}
			if signer == "" || !pinned(signer) {
				prefix := "WARN follow: "
				if kind == "private-registry" {
					prefix = "WARN private-registry follow: "
				}
				fmt.Fprintf(stderr, runWarning+prefix+"skipped %q (unsigned, invalid or unpinned signature, or invalid signer config)\n", name)
				events = append(events, "signature")
				continue
			}
			if kind == "private-registry" {
				events = append(events, followPrivate(r, doc, origin, signer, pinned, preview, interactive, stderr))
				continue
			}
			event, err := follower.Apply(doc, origin, signer)
			if err != nil {
				fmt.Fprintf(stderr, runWarning+"WARN follow: skipped %q (%s); check the signed statement, signer and local stores before retrying\n", origin, err)
			} else if event == "stale" {
				fmt.Fprintf(stderr, runWarning+"WARN follow: skipped older statement from %q\n", origin)
			}
			events = append(events, event)
		}
		if len(events) == 0 {
			if kind == "host-allow" {
				fmt.Fprintln(stderr, runInfo+"follow: nothing to do")
			}
			continue
		}
		message, rc, err := runhistory.FollowSummary(kind, events)
		if err != nil {
			return 1
		}
		if message != "" {
			fmt.Fprintln(stderr, runInfo+message)
		}
		if rc != 0 {
			status = rc
		}
	}
	if status != 0 && privateOnly {
		fmt.Fprintln(stderr, runWarning+"operator override: inspect the statements or use safe run private-registry add at an operator terminal")
	} else if status != 0 {
		fmt.Fprintln(stderr, runWarning+"operator override: inspect the statements and use safe run host-allow import <file> for reviewed host pins or private-registry add at an operator terminal")
	}
	return status
}

func followPrivate(r roots.Roots, doc []byte, origin, primary string, pinned func(string) bool, preview, interactive bool, stderr io.Writer) string {
	result, err := privtrust.ApplyPinnedStatement(r.Config+"/run/private-follow-state.json", origin, primary, doc, preview, pinned)
	if len(result.Warnings) > 0 {
		fmt.Fprintf(stderr, runWarning+"WARN private-registry follow: skipped %d invalid registries from %q\n", len(result.Warnings), origin)
	}
	if err != nil || result.Result == "older" || result.Result == "collision" {
		reason := "invalid or unwritable statement"
		switch result.Result {
		case "unpinned":
			reason = "signer no longer pinned or signer configuration unreadable"
		case "older":
			reason = "older statement"
		case "collision":
			reason = "different statement at the accepted generation (collision)"
		}
		fmt.Fprintf(stderr, runWarning+"WARN private-registry follow: rejected %q (%s)\n", origin, reason)
		return "failed"
	}
	if result.Result == "current" {
		return "current"
	}
	action := "would follow"
	if !preview {
		action = "followed"
		logTrustEvent(r, "private-registry", "follow:"+origin, "PRIVATE_STATEMENT_FOLLOWED", "generation="+result.Generation+" signer="+primary+" registries="+strings.Join(result.Registries, ","), interactive, stderr)
	}
	fmt.Fprintf(stderr, runInfo+"%s private registries from %s (generation %s): %s\n", action, origin, result.Generation, strings.Join(result.Registries, ", "))
	return "applied"
}
