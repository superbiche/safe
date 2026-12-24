package golang

import (
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/lane"
)

func TestTheCommandThatAsksForAnotherVersion(t *testing.T) {
	pick := lane.Pick{Name: "x.test/a", Version: "v1.2.0"}
	for line, want := range map[string]string{
		"get x.test/a@v1.3.0":         "go get x.test/a@v1.2.0",
		"get -u x.test/a/sub@v1.3.0":  "go get -u x.test/a/sub@v1.2.0",
		"get x.test/b@v1.0.0":         "go get x.test/b@v1.0.0 x.test/a@v1.2.0",
		"mod tidy":                    "go get x.test/a@v1.2.0",
		"-C sub build ./...":          "go -C sub get x.test/a@v1.2.0",
		"-C sub get x.test/a@upgrade": "go -C sub get x.test/a@v1.2.0",
	} {
		args := strings.Fields(line)
		c := &command{args: args, line: readLine(args)}
		if got := strings.Join(c.Again(nil, []lane.Pick{pick}), " "); got != want {
			t.Errorf("go %s: got %q, want %q", line, got, want)
		}
	}
}
