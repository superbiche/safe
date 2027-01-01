package pkgaudit

import (
	"crypto/sha256"
	"fmt"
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

// PipConfigSources returns the non-default sources in the same snapshot
// as pip's requirement settings. Only an identity may cross the command
// line. Do not copy credentials, a URL query or an arbitrary local path.
func PipConfigSources(settings map[string]string) []string {
	var sources []string
	for _, key := range []string{"index-url", "extra-index-url", "find-links"} {
		for _, raw := range strings.Fields(settings[key]) {
			source := canonicalSource(raw)
			if key != "find-links" && publicDefault("python", source) {
				continue
			}
			if !strings.HasPrefix(source, "https://") && !strings.HasPrefix(source, "http://") || strings.Contains(source, "@") {
				source = fmt.Sprintf("local:pip-config-%x", sha256.Sum256([]byte(source)))
			}
			sources = append(sources, source)
		}
	}
	if pythonTrue(settings["no-index"]) {
		sources = append(sources, noIndex)
	}
	return sources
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
