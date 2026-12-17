// Package releasetag parses local Git output. Git still resolves the tag
// object and checks ancestry. GPG verifies the original bytes.
package releasetag

import (
	"regexp"
	"strings"
)

var (
	stable   = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	objectID = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
)

// Newest selects the highest strictly newer stable tag, or the empty
// string. Only the installed version is supplied without a v prefix.
func Newest(installed, refs string) (string, bool) {
	base := "v" + installed
	if !stable.MatchString(base) || strings.ContainsRune(refs, 0) {
		return "", false
	}
	best := base
	for line := range strings.Lines(refs) {
		tag := strings.TrimSuffix(line, "\n")
		if stable.MatchString(tag) && newer(tag, best) {
			best = tag
		}
	}
	if best == base {
		return "", true
	}
	return best, true
}

// Stable components have no leading zeroes, so decimal width followed
// by byte order compares them exactly without a machine integer limit.
func newer(a, b string) bool {
	a, b = a[1:], b[1:]
	for a != "" {
		x, restA, _ := strings.Cut(a, ".")
		y, restB, _ := strings.Cut(b, ".")
		if len(x) != len(y) {
			return len(x) > len(y)
		}
		if x != y {
			return x > y
		}
		a, b = restA, restB
	}
	return false
}

// SignatureLine returns the first line of the detached signature, counted
// from one, or zero for an unsuitable tag. Keep the existing refusal of
// repeated header lines anywhere in the object, including the message.
func SignatureLine(tag, commit, raw string) int {
	if !stable.MatchString(tag) || !objectID.MatchString(commit) || strings.ContainsRune(raw, 0) {
		return 0
	}
	header := [...]string{"object " + commit, "type commit", "tag " + tag}
	var n, start int
	var body, end bool
	for line := range strings.Lines(raw) {
		n++
		line = strings.TrimSuffix(line, "\n")
		if n <= len(header) {
			if line != header[n-1] {
				return 0
			}
			continue
		}
		switch {
		case strings.HasPrefix(line, "object "), strings.HasPrefix(line, "type "), strings.HasPrefix(line, "tag "):
			return 0
		case line == "":
			body = true
		case line == "-----BEGIN PGP SIGNATURE-----" && start == 0:
			if !body {
				return 0
			}
			start = n
		case line == "-----END PGP SIGNATURE-----" && start != 0:
			end = true
		}
	}
	if !end {
		return 0
	}
	return start
}
