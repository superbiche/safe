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
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/runprobe"
	"github.com/superbiche/safe/internal/runstore"
)

// Keep the operator's replay command on one line and preserve filename bytes.
func importPath(path string) string {
	var b strings.Builder
	b.WriteString("$'")
	for i := 0; i < len(path); i++ {
		switch c := path[i]; {
		case c == '\'' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 32 || c >= 127:
			fmt.Fprintf(&b, `\x%02x`, c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('\'')
	return b.String()
}

func nativeHostImport(r roots.Roots, path string, dryRun, noInit bool, stdin io.Reader, out, stderr io.Writer) int {
	raw, err := jsonfile.ReadRegular(path)
	if err != nil {
		fmt.Fprintln(stderr, runError+"cannot read import file: "+importPath(path))
		return 1
	}
	rows, err := runstore.HostImport(raw)
	if err != nil {
		fmt.Fprintln(stderr, runError+"malformed host-allow export (expected schema safe-host-allow-export/1 or safe-host-allow-export/2): "+importPath(path))
		return 1
	}
	if !dryRun && !operatorTerminal(stdin, os.Getenv) {
		fmt.Fprintln(stderr, runError+"BLOCKED: host-allow import requires an interactive operator terminal")
		fmt.Fprintln(stderr, runError+"  ask the operator to run: safe run host-allow import "+importPath(path))
		fmt.Fprintln(stderr, runError+"  agent contract: safe explain")
		return 102
	}
	if !dryRun && !noInit && runconfig.Init(r.Config+"/run", r.Data+"/run") != nil {
		fmt.Fprintln(stderr, runError+"cannot initialize runner stores; check the configuration and data directories")
		return 1
	}
	if len(rows) == 0 {
		fmt.Fprintln(stderr, runInfo+"import: no packages in "+importPath(path))
		return 0
	}
	return importHostRows(r, rows, dryRun, terminalFile(stdin) && terminalFile(out), stderr, runprobe.VersionDocument)
}

type importFetch func(roots.Roots, string, string, string) ([]byte, error)

// Each pin is independent. A failed store read or write stops the batch.
// Conflicts and unverified rows are reported without losing valid siblings.
func importHostRows(r roots.Roots, rows []runstore.ImportRow, dryRun, interactive bool, stderr io.Writer, fetch importFetch) int {
	config := r.Config + "/run"
	file := config + "/host-allow.json"
	added := 0
	for _, row := range rows {
		if row.State != "ready" {
			reason := "invalid entry fields"
			switch row.State {
			case "object":
				reason = "entry is not an object"
			case "version":
				reason = "not an exact pinned version"
			case "ecosystem":
				reason = "unknown ecosystem"
			case "name":
				reason = "invalid package name"
			}
			fmt.Fprintf(stderr, runWarning+"skip %q: %s\n", row.Name, reason)
			continue
		}
		var local []byte
		var err error
		if dryRun {
			local, err = exportSnapshot(file)
		} else {
			local, err = jsonfile.ReadRegular(file)
		}
		if err != nil {
			fmt.Fprintln(stderr, runError+"cannot read host-allow; check "+file+" and retry")
			return 1
		}
		review, err := runstore.ReviewHostImport(local, row)
		if err != nil {
			fmt.Fprintln(stderr, runError+"cannot review host-allow; check "+file+" and retry")
			return 1
		}
		target := row.Name + "@" + row.Version
		if review.Conflict == "version" {
			fmt.Fprintf(stderr, "  CONFLICT %s: local version differs from the import — resolve with: safe run host-allow update %s\n", row.Name, target)
			continue
		}
		if review.Conflict != "" {
			fmt.Fprintf(stderr, "  CONFLICT %s: local %s differs from the import — review the local pin at an operator terminal before retrying\n", row.Name, review.Conflict)
			continue
		}
		if review.Present {
			fmt.Fprintln(stderr, "  present  "+target+" (already allowed)")
			continue
		}
		public := func() bool { return publicGrant(config, review.Registry, row.Name) }
		private := runWarning + "skip " + target + ": private or unverifiable registry policy; check private-registry trust and signer settings"
		if !public() {
			fmt.Fprintln(stderr, private)
			continue
		}
		doc, fetchErr := fetch(r, review.Registry, row.Name, row.Version)
		sha, err := runstore.RegistryIntegrity(review.Registry, row.Name, row.Version, doc)
		if fetchErr != nil || err != nil {
			fmt.Fprintln(stderr, runWarning+"skip "+target+": could not verify this version against the registry (unknown version or registry unreachable) — add it by hand if intended")
			continue
		}
		if row.SHA != "" && row.SHA != sha {
			fmt.Fprintln(stderr, runWarning+"skip "+target+": integrity mismatch — investigate before importing")
			continue
		}
		if dryRun {
			if !public() {
				fmt.Fprintln(stderr, private)
				continue
			}
			fmt.Fprintf(stderr, "  would-add %s [%s]\n", target, row.Ecosystem)
		} else {
			ok, err := publishImport(r, file, review, sha, target, interactive, stderr, public)
			if err != nil {
				fmt.Fprintln(stderr, runError+err.Error())
				return 1
			}
			if !ok {
				continue
			}
			fmt.Fprintln(stderr, runInfo+"imported "+target)
		}
		added++
	}
	if dryRun {
		fmt.Fprintf(stderr, runInfo+"dry-run: %d to add, %d skipped (no changes written)\n", added, len(rows)-added)
	} else {
		fmt.Fprintf(stderr, runInfo+"import complete: %d added, %d skipped\n", added, len(rows)-added)
	}
	return 0
}

func publishImport(r roots.Roots, file string, review runstore.ImportReview, sha, target string, interactive bool, stderr io.Writer, public func() bool) (bool, error) {
	zone, err := systemZone()
	if err != nil {
		return false, errors.New("cannot date host-allow import")
	}
	policyChanged := errors.New("private registry policy changed")
	var count int
	var logged bool
	err = jsonfile.EditSnapshotThen(file, func(snapshot []byte) (any, error) {
		if !public() {
			return nil, policyChanged
		}
		edit, err := review.Apply(snapshot, sha, time.Now().In(zone).Format(time.DateOnly))
		count = edit.Count
		return edit.Document, err
	}, func() {
		logged = logHostWrite(r, target, "import", count, interactive, stderr)
	})
	switch {
	case errors.Is(err, policyChanged):
		fmt.Fprintln(stderr, runWarning+"skip "+target+": private registry policy changed; review and retry")
	case errors.Is(err, runstore.ErrImportConflict):
		fmt.Fprintln(stderr, runWarning+"CONFLICT "+target+": local pin changed during registry verification; review the entry and retry")
	case errors.Is(err, jsonfile.ErrBusy):
		return false, errors.New("host-allow lock timeout; wait for the other writer to finish and retry")
	case err != nil:
		return false, errors.New("cannot update host-allow; check the local store and retry")
	case !logged:
		return false, errors.New("host-allow changed locally; check the audit log and pin before retrying")
	default:
		return true, nil
	}
	return false, nil
}
