package main

import (
	"io"

	"github.com/superbiche/safe/internal/runstore"
)

// Import and follow keep their transport. Read the raw body before Bash
// can discard NUL bytes or line endings, and echo the request in the reply.
func runHostIntegrity(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 4 || (args[0] != "public" && args[0] != "verify") {
		return 2
	}
	op, registry, name, version := args[0], args[1], args[2], args[3]
	r, err := loadRoots()
	if err != nil || !runstore.RegistryTarget(registry, name, version) {
		return 1
	}
	if op == "public" {
		if !publicGrant(r.Config+"/run", registry, name) {
			return 1
		}
		return writeToolFields(out, []string{"host-public/1", registry, name, version})
	}
	raw, err := io.ReadAll(in)
	if err != nil {
		return 3
	}
	sha, err := runstore.RegistryIntegrity(registry, name, version, raw)
	if err != nil || !publicGrant(r.Config+"/run", registry, name) {
		return 1
	}
	return writeToolFields(out, []string{"host-integrity/1", registry, name, version, sha})
}
