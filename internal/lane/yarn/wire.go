package yarn

import (
	"bytes"
	"strings"

	"github.com/superbiche/safe/internal/seam"
)

// The suites run the real Yarn against a registry on this machine. The test
// parameter yarn_wire names what stands for which registry, as pairs separated
// by spaces: https://registry.npmjs.org=http://127.0.0.1:4873. The settings and
// the environment Yarn gets have the second, and what is read back from it the
// first. A released program has no such parameter (package seam), and every
// function here returns what it got.

func wires() (pairs [][2]string) {
	value, _ := seam.Value("yarn_wire")
	for _, pair := range strings.Fields(value) {
		if from, to, ok := strings.Cut(pair, "="); ok {
			pairs = append(pairs, [2]string{from, to})
		}
	}
	return pairs
}

func wired(env []string) []string {
	if len(wires()) == 0 {
		return env
	}
	for i, entry := range env {
		env[i] = string(wiredFile([]byte(entry)))
	}
	return append(env, "YARN_UNSAFE_HTTP_WHITELIST=127.0.0.1")
}

func wiredFile(raw []byte) []byte {
	for _, pair := range wires() {
		raw = bytes.ReplaceAll(raw, []byte(pair[0]), []byte(pair[1]))
	}
	return raw
}

func unwired(raw []byte) []byte {
	for _, pair := range wires() {
		raw = bytes.ReplaceAll(raw, []byte(pair[1]), []byte(pair[0]))
	}
	return raw
}
