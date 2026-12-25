//go:build linux

package uv

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/lane"
)

// Again asks for a package the command names, and for one that pyproject.toml
// holds back, with a requirement. uv.lock alone holds the others, and
// --upgrade-package moves one of them there.
func (c *command) Again(_ *lane.Run, picks []lane.Pick) []string {
	var given, now, upgrades []string
	held := false
	for _, pick := range picks {
		if c.line.verb == "add" {
			at := slices.IndexFunc(c.line.operands, func(word string) bool { return requirementName(word) == pick.Name })
			if at >= 0 {
				word := c.line.operands[at]
				if !slices.Contains(c.args, word) {
					return nil // a requirements file has it
				}
				given, now = append(given, word), append(now, exactly(word, pick.Version))
				continue
			}
		}
		if word := c.holds(pick); word != "" {
			if len(c.line.adding) > 0 || filepath.Join(c.projectDir, pick.Dir) != c.start {
				return nil // the requirement would go to another place
			}
			held, now = true, append(now, exactly(word, pick.Version))
			continue
		}
		upgrades = append(upgrades, "--upgrade-package", pick.Name+"=="+pick.Version)
	}
	if c.line.verb == "add" {
		return append(append([]string{"uv"}, lane.Reworded(c.args, given, now)...), upgrades...)
	}
	if !held && !c.line.frozen && !c.line.locked && c.line.after > 0 {
		return slices.Concat([]string{"uv"}, c.args[:c.line.after], upgrades, c.args[c.line.after:])
	}
	// The command itself changes no version.
	words := []string{"uv"}
	if c.line.directory != "" {
		words = append(words, "--directory", c.line.directory)
	}
	if c.line.project != "" {
		words = append(words, "--project", c.line.project)
	}
	if held {
		return slices.Concat(words, []string{"add"}, now, upgrades)
	}
	return slices.Concat(words, []string{"lock"}, upgrades)
}

// holds gives the requirement of a pyproject.toml that does not let uv take a
// version.
func (c *command) holds(pick lane.Pick) string {
	if !pick.Direct {
		return ""
	}
	doc, err := readManifest(filepath.Join(c.projectDir, pick.Dir, "pyproject.toml"))
	if err != nil {
		return ""
	}
	words, _ := doc.Table.Table("project").Strings("dependencies")
	for _, word := range words {
		if requirementName(word) == pick.Name && (exact.MatchString(word) || pick.CrossesMajor && !open.MatchString(word)) {
			return word
		}
	}
	return ""
}

var (
	// whole is the name of a requirement with its extras, and open a
	// requirement without an upper bound.
	whole = regexp.MustCompile(`\A\s*[A-Za-z0-9._-]+\s*(?:\[[^]]*\])?`)
	open  = regexp.MustCompile(`\A\s*[A-Za-z0-9._-]+\s*(?:\[[^]]*\])?\s*(?:>=?[^,;<]*)?(?:;.*)?\z`)
)

// exactly is a requirement with another version: its extras and its marker stay.
func exactly(word, version string) string {
	now := strings.TrimSpace(whole.FindString(word)) + "==" + version
	if _, marker, ok := strings.Cut(word, ";"); ok {
		now += " ; " + strings.TrimSpace(marker)
	}
	return now
}
