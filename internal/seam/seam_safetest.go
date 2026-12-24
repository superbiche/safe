//go:build safetest

package seam

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Enabled reports whether this build reads test parameters.
const Enabled = true

// File is the name of the parameter file, beside the resolved program.
const File = "safe-test-seams"

var load = sync.OnceValue(func() map[string]string {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(exe), File))
	if err != nil {
		return nil
	}
	values := map[string]string{}
	for line := range strings.Lines(string(data)) {
		if key, value, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "="); ok && !strings.HasPrefix(key, "#") {
			values[key] = value
		}
	}
	return values
})

// Value returns the test parameter of that name.
func Value(name string) (string, bool) {
	value, ok := load()[name]
	return value, ok
}

// Kept returns a variable of the caller that the layout of the program under
// test keeps (safe_test_layout --seam).
func Kept(name string) (string, bool) {
	if _, ok := Value("keep." + name); !ok {
		return "", false
	}
	return os.LookupEnv(name)
}
