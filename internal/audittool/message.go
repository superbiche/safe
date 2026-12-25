package audittool

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/laneredact"
)

// Errorf prints one line of the auditor on stderr, in the color of an error.
func Errorf(h *host.Host, format string, args ...any) { say(h, "31", format, args...) }

// Warnf prints one line on stderr, in the color of a warning.
func Warnf(h *host.Host, format string, args ...any) { say(h, "33", format, args...) }

// Infof prints one line on stderr.
func Infof(h *host.Host, format string, args ...any) { say(h, "36", format, args...) }

// Verbosef prints one line on stderr when the caller asked for progress.
func Verbosef(h *host.Host, format string, args ...any) {
	if h.Verbose() {
		say(h, "36", "verbose: "+format, args...)
	}
}

// Fail prints an error and returns the exit status of a refused command.
func Fail(h *host.Host, format string, args ...any) int {
	Errorf(h, format, args...)
	return 1
}

func say(h *host.Host, color, format string, args ...any) {
	fmt.Fprintf(h.Stderr, "\033[%sm%s:\033[0m %s\n", color, "safe audit", fmt.Sprintf(format, laneredact.Args(args)...))
}

// Clean makes a value of a package, a registry or a project safe to print on
// one line.
func Clean(value string) string {
	value = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) && !unicode.Is(unicode.Prepended_Concatenation_Mark, r) {
			return -1
		}
		return r
	}, value)
	return strings.Join(strings.FieldsFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
}
