// Package gpgstatus reads machine records produced by GPG. It never opens
// a keyring, verifies a signature or decides whether a signer is pinned.
package gpgstatus

import (
	"regexp"
	"strings"
)

var fingerprint = regexp.MustCompile(`^([A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$`)

// ValidFingerprint accepts full fingerprints only. Matching a key ID or
// converting case is not part of parsing GPG's output.
func ValidFingerprint(s string) bool { return fingerprint.MatchString(s) }

// ExportedPrimary requires one usable primary in --show-keys output.
// A subkey fingerprint cannot stand in for a missing primary fingerprint.
func ExportedPrimary(raw string) string {
	var primary string
	var seen, pending bool
	for line := range strings.Lines(raw) {
		fields := strings.SplitN(strings.TrimSuffix(line, "\n"), ":", 11)
		switch fields[0] {
		case "pub":
			if seen || len(fields) < 2 || fields[1] == "r" || fields[1] == "e" {
				return ""
			}
			seen, pending = true, true
		case "sub":
			pending = false
		case "fpr":
			if pending {
				if len(fields) < 10 || !ValidFingerprint(fields[9]) {
					return ""
				}
				primary, pending = fields[9], false
			}
		}
	}
	return primary
}

// SubkeyPrimary looks up a full subkey fingerprint for an operator hint.
// The result is never itself used to add a signing authority.
func SubkeyPrimary(raw, want string) string {
	if !ValidFingerprint(want) {
		return ""
	}
	var record, primary string
	for line := range strings.Lines(raw) {
		fields := strings.SplitN(strings.TrimSuffix(line, "\n"), ":", 11)
		switch fields[0] {
		case "pub":
			record, primary = "pub", ""
		case "sub":
			record = "sub"
		case "fpr":
			if record == "pub" {
				record = ""
				if len(fields) >= 10 && ValidFingerprint(fields[9]) {
					primary = fields[9]
				}
			} else if record == "sub" && len(fields) >= 10 && fields[9] == want {
				return primary
			}
		}
	}
	return ""
}

// VerifiedPrimary reads --status-fd only after GPG has returned success.
// Release tags reject adverse key statuses too. For statements, KEYEXPIRED
// and KEYREVOKED can refer to an unrelated subkey of a healthy primary.
func VerifiedPrimary(raw string, release bool) string {
	var primary string
	good := false
	for line := range strings.Lines(raw) {
		fields := strings.FieldsFunc(strings.TrimSuffix(line, "\n"), func(r rune) bool { return r == ' ' || r == '\t' })
		if len(fields) < 2 || fields[0] != "[GNUPG:]" {
			continue
		}
		switch fields[1] {
		case "GOODSIG":
			good = true
		case "REVKEYSIG", "EXPKEYSIG", "EXPSIG":
			return ""
		case "BADSIG", "ERRSIG", "KEYREVOKED", "KEYEXPIRED":
			if release {
				return ""
			}
		case "VALIDSIG":
			if primary != "" || len(fields) < 3 {
				return ""
			}
			// Newer records name the primary after the signing subkey.
			primary = fields[2]
			if len(fields) >= 12 {
				primary = fields[11]
			}
			if !ValidFingerprint(primary) {
				return ""
			}
		}
	}
	if !good {
		return ""
	}
	return primary
}
