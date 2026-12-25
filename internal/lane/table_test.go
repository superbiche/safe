package lane

import (
	"os"
	"regexp"
	"slices"
	"testing"
)

// The refusal table of the documentation tells an operator which refusals they
// can answer. A kind the code gains, or loses, must show there.
func TestTheRefusalTableNamesTheKindsOfTheLane(t *testing.T) {
	names := func(path, pattern string) (found []string) {
		text, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range regexp.MustCompile(pattern).FindAllSubmatch(text, -1) {
			found = append(found, string(match[1]))
		}
		slices.Sort(found)
		return found
	}
	code := names("stop.go", `(?m)^\t\w+\s+Kind = "(\w+)"$`)
	table := names("../../docs/configuration.md", "(?m)^\\| \\*\\*`(\\w+)`\\*\\*: ")
	if len(code) == 0 || !slices.Equal(code, table) {
		t.Errorf("the kinds of the code %v, the bold rows of the table %v", code, table)
	}
}
