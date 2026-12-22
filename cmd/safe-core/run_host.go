package main

import (
	"encoding/json"
	"io"
	"path/filepath"
	"strconv"

	"github.com/superbiche/safe/internal/runstore"
)

// Add carries the override, update the reviewed entry. Import carries
// both, with an explicit null for an absent entry. Keep JSON off argv.
func runHost(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 2 || !filepath.IsAbs(args[1]) {
		return 2
	}
	op, dir := args[0], args[1]
	n := 6
	switch op {
	case "remove":
		n = 1
	case "import":
		n = 7
	case "add", "update":
	default:
		return 2
	}
	f, ok := toolFields(in)
	if !ok || len(f) != n {
		return 3
	}
	store, err := readReportFile(filepath.Join(dir, "store"))
	if err != nil {
		return 3
	}
	var grant *runstore.HostGrant
	var reviewed []byte
	if op != "remove" {
		grant = &runstore.HostGrant{Version: f[1], SHA: f[2], Ecosystem: f[3], Added: f[4]}
		if op == "update" {
			reviewed = []byte(f[5])
		} else {
			grant.Override = []byte(f[5])
		}
	}
	var edit runstore.Edit
	if op == "import" {
		edit, err = runstore.PrepareHostImport(store, f[0], *grant, []byte(f[6]))
	} else {
		edit, err = runstore.PrepareHost(store, f[0], grant, reviewed)
	}
	if err != nil || writeStoreCandidate(dir, edit) != nil {
		return 3
	}
	return writeToolFields(out, []string{"host-allow", op, edit.Key, strconv.Itoa(edit.Count)})
}

func writeStoreCandidate(dir string, edit runstore.Edit) error {
	return writeReportFile(filepath.Join(dir, "candidate"), func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(edit.Document)
	})
}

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
