//go:build linux

package gate

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// composerVariable is the path of a real Composer.
// tests/live/composer_abbrev_oracle.sh finds the one of the machine.
const composerVariable = "SAFE_TEST_COMPOSER"

// The gate keeps its own list of Composer's commands. Composer answers from a
// directory without a project, and runs no plugin and no script.
func TestComposerExpandsTheNamesTheGateRefuses(t *testing.T) {
	path := os.Getenv(composerVariable)
	if path == "" {
		t.Skip(composerVariable + " names no Composer")
	}
	dir := t.TempDir()
	ask := func(args ...string) string {
		cmd := exec.Command(path, append([]string{"--no-plugins", "--no-scripts", "--no-cache", "--no-ansi"}, args...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "HOME="+dir, "COMPOSER_HOME="+dir+"/home", "COMPOSER_ALLOW_SUPERUSER=1")
		out, err := cmd.Output()
		if err != nil {
			t.Errorf("composer %s: %v", strings.Join(args, " "), err)
		}
		return string(out)
	}

	names := 0
	for _, line := range strings.Split(ask("list", "--raw"), "\n") {
		name, _, _ := strings.Cut(line, " ")
		if name == "" {
			continue
		}
		names++
		// Composer finds a command whatever the case of its name.
		for _, word := range []string{name, strings.ToUpper(name)} {
			if full := (composerCommand{name: word}).canonical(); full != "" {
				t.Errorf("composer %s is a command, and the gate refuses it as %s", word, full)
			}
		}
	}
	if names < 20 {
		t.Errorf("composer lists %d commands", names)
	}

	for _, word := range words("u up upgrade creat create-p reins reinst g globa req i inst") {
		full := (composerCommand{name: word}).canonical()
		if word == "g" || word == "globa" {
			full = "global"
		}
		// The help of a command starts with what it does, and ends its usage
		// with its name.
		if usage := ask(word, "--help"); full == "" || !strings.Contains(usage, "\n  "+full+" ") {
			t.Errorf("composer %s: the gate reads %q, and Composer answers\n%.300s", word, full, usage)
		}
	}
}
