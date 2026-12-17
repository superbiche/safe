// Package fpreport renders the evidence an operator needs to review a refusal.
package fpreport

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/strictjson"
)

type advisory struct{ ID, Severity, Fixed string }

// Project only known evidence fields. In particular, never quote a registry
// URL, Socket error, free-form note, or the complete audit response.
type evidence struct {
	Package, Ecosystem, Verdict string
	Versions                    []string `json:"resolved_versions"`
	Causes                      []string `json:"warn_causes"`
	Resolution                  struct{ Method, Status string }
	OSV                         struct {
		Status         string
		Vulns          []json.RawMessage
		Classification struct{ Affecting, Remediated []advisory }
	}
	Socket struct {
		Status string
		Raw    json.RawMessage
	}
}

func fallback(s, other string) string {
	if s == "" {
		return other
	}
	return s
}

func (e evidence) socketLine() (string, error) {
	status := e.Socket.Status
	switch status {
	case "skipped":
		return "skipped (deliberately disabled by policy)", nil
	case "pending", "consent_required", "out_of_scope":
		return status, nil
	case "":
		return "n/a", nil
	case "ok":
		var raw struct {
			Data struct {
				Self struct {
					Alerts []struct{ Name, Severity, Category string }
				}
			}
		}
		if len(e.Socket.Raw) > 0 && json.Unmarshal(e.Socket.Raw, &raw) != nil {
			return "", os.ErrInvalid
		}
		var alerts []string
		for _, a := range raw.Data.Self.Alerts {
			alerts = append(alerts, fmt.Sprintf("%s [%s/%s]", a.Name, a.Severity, a.Category))
		}
		if len(alerts) > 0 {
			return "ok · " + strings.Join(alerts, ", "), nil
		}
		return "ok", nil
	default:
		return "the check failed (see the local receipt for details)", nil
	}
}

var unsafeVersion = regexp.MustCompile(`[^0-9A-Za-z._-]`)
var slug = strings.NewReplacer("@", "_at_", "/", "_", ":", "_", " ", "_")

func (e evidence) receipt(dir, date string) string {
	// Only name a file the audit actually saved. An unresolved check can
	// lack a primary version, and a check can span midnight.
	if e.Package != "" && len(e.Versions) > 0 {
		path := dir + "/" + date + "-" + slug.Replace(e.Package) + "-" + unsafeVersion.ReplaceAllString(e.Versions[0], "-") + ".json"
		if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() {
			return path
		}
	}
	return dir + "/"
}

func Note(raw []byte, spec, source, date, checks string, code int) (string, error) {
	var e evidence
	if !utf8.Valid(raw) || strictjson.RejectRepeatedMembers(raw) != nil || json.Unmarshal(raw, &e) != nil || e.Verdict == "" {
		return "", os.ErrInvalid
	}
	socket, err := e.socketLine()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Suspected false positive for `%s`\n\nReported by %s on %s.\n\n## What was checked\n\n", spec, source, date)
	command := "safe audit package-audit " + spec + " --json"
	if e.Ecosystem != "" {
		command += " --ecosystem " + e.Ecosystem
	}
	fmt.Fprintf(&b, "    %s\n\nThe check returned **%s** with exit code `%d`.\n\n", command, e.Verdict, code)
	fmt.Fprintf(&b, "## Resolution\n\nRequested `%s`. Resolved versions `%s`. Method `%s` (%s).\n\n",
		spec, fallback(strings.Join(e.Versions, ", "), "unresolved"), fallback(e.Resolution.Method, "unknown"), fallback(e.Resolution.Status, "unknown"))
	for _, group := range []struct {
		name string
		rows []advisory
	}{
		{"Affecting", e.OSV.Classification.Affecting}, {"Remediated", e.OSV.Classification.Remediated},
	} {
		fmt.Fprintf(&b, "## %s advisories\n\n", group.name)
		if len(group.rows) == 0 {
			b.WriteString("None reported.\n")
		}
		for _, a := range group.rows {
			if a.ID == "" {
				return "", os.ErrInvalid
			}
			fmt.Fprintf(&b, "- `%s` (%s) — fixed at `%s`\n", a.ID, fallback(a.Severity, "unknown"), fallback(a.Fixed, "no fixed version"))
		}
		b.WriteByte('\n')
	}
	b.WriteString("Compare the fixed bounds with the resolved versions and check whether Socket or the blocklist explains the refusal.\n\n## Verdict inputs\n\n")
	fmt.Fprintf(&b, "- Socket %s\n- OSV %s (%d advisories fetched)\n- WARN causes %s\n\n", socket, fallback(e.OSV.Status, "n/a"), len(e.OSV.Vulns), fallback(strings.Join(e.Causes, ", "), "none"))
	fmt.Fprintf(&b, "## Local receipt\n\n`%s`\n\n", e.receipt(checks, date))
	b.WriteString("Nothing was auto-applied. The operator must validate this report before any change to a verdict or allowlist.\n")
	return b.String(), nil
}
