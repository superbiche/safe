package pkgaudit

import (
	"slices"
	"strings"
)

// PipSettings are the options that pip's configuration files set for a
// command, by name and as one line each. files are in the order pip reads
// them, and the last one that sets an option wins. The command's own section
// then wins over [global]. An empty value sets nothing.
func PipSettings(command string, files []string) map[string]string {
	sections := pipConfig{}
	for _, file := range files {
		for section, options := range readPipConfig(file) {
			for option, lines := range options {
				if sections[section] == nil {
					sections[section] = map[string][]string{}
				}
				sections[section][option] = lines
			}
		}
	}
	settings := map[string]string{}
	for _, section := range []string{"global", command} {
		for option, lines := range sections[section] {
			lines = slices.DeleteFunc(slices.Clone(lines), func(line string) bool { return line == "" })
			if len(lines) > 0 {
				settings[option] = strings.Join(lines, " ")
			}
		}
	}
	return settings
}

// NpmSatisfies reports whether an npm range admits a version. A range that
// cannot be read exactly admits none.
func NpmSatisfies(version, text string) bool {
	bounds, ok := npmRange(text)
	if !ok || version == "" {
		return false
	}
	for _, b := range bounds {
		if !b.admits(version) {
			return false
		}
	}
	return true
}
