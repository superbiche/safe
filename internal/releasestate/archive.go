package releasestate

import "strings"

// Archive checks the extracted VERSION and Git's unquoted ls-tree -rz
// names. The caller checks Git's exit status and the final NUL first.
// Paths are arbitrary bytes. Never split on newlines or clean a name.
func Archive(version, raw string, names []string) string {
	found, attributes := false, false
	for _, name := range names {
		switch {
		case name == "":
			return "invalid"
		case name == "VERSION":
			found = true
		case name == ".gitattributes" || strings.HasSuffix(name, "/.gitattributes"):
			attributes = true
		}
	}
	if !found {
		return "invalid"
	}
	// Match LC_ALL=C tr -d '[:space:]' even for embedded whitespace.
	compact := strings.Join(strings.FieldsFunc(raw, func(r rune) bool {
		return r == ' ' || ('\t' <= r && r <= '\r')
	}), "")
	if version == "" || compact != version {
		return "version"
	}
	if attributes {
		return "attributes"
	}
	return "ok"
}
