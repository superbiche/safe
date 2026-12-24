// Package roots reads the roots record (ticket 1682, B2): the one file `safe-roots` beside safe's programs
// that names where safe reads and writes its configuration, stores, receipts, logs, caches and state. No
// environment variable, no HOME and no XDG variable names a root. This is the Go twin of safe_roots_load in
// bin/safe, bin/safe-run and bin/safe-audit (tests/contract/roots_record.sh holds the two to the same answers).
package roots

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// MaxRecordBytes is the one size bound of the four readers: a record is a few hundred bytes.
const MaxRecordBytes = 4096

// Keys are the record's keys, in the order the installer writes them.
var Keys = []string{"home", "config", "data", "bin", "completions", "cache", "zshrc"}

// Roots is a parsed record.
type Roots struct {
	Home, Config, Data, Bin, Completions, Cache, Zshrc string
	// Source is "record" (an installed layout), "dev-record" (a record in a development checkout) or
	// "dev-checkout" (no record: the git-ignored .safe-dev-roots directory of the checkout).
	Source string
	// Record is the record's path ("" for the checkout default).
	Record string
}

// Refusal is a record that cannot be used: the caller prints it as one line and exits 100.
type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return r.Line("safe-core") }

// Line is the refusal as the named program prints it.
func (r *Refusal) Line(program string) string {
	return program + ": BLOCKED — the roots record " + r.Reason + "; re-run install.sh from a release checkout, at your terminal, to write it; details: safe explain"
}

func refuse(format string, a ...any) error { return &Refusal{Reason: fmt.Sprintf(format, a...)} }

// ForExecutable loads the record beside the running executable, resolved.
func ForExecutable() (Roots, error) {
	exe, err := os.Executable()
	if err != nil {
		return Roots{}, refuse("cannot be located: the program's own path is unknown (%v)", err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return Roots{}, refuse("cannot be located: %v", err)
	}
	return Load(filepath.Dir(exe))
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

// checkout reports whether dir is a directory of a development checkout of
// safe (its bin/), rather than an installation.
func checkout(dir string) bool {
	return exists(filepath.Join(dir, "..", "cmd", "safe-core", "main.go")) || exists(filepath.Join(dir, "..", "lib", "gate-lib.sh"))
}

// Load reads the record beside dir (the directory a program is in).
func Load(dir string) (Roots, error) {
	file := filepath.Join(dir, "safe-roots")
	layout := "installed"
	if exists(filepath.Join(dir, "safe-gate-lib.sh")) {
		layout = "installed"
	} else if checkout(dir) {
		layout = "dev"
	}
	if !exists(file) {
		if layout != "dev" {
			return Roots{}, refuse("is missing beside %s/ (an installed layout cannot run without it)", dir)
		}
		checkout, err := filepath.Abs(filepath.Join(dir, ".."))
		if err != nil {
			return Roots{}, refuse("cannot be located: %v", err)
		}
		if real, err := filepath.EvalSymlinks(checkout); err == nil {
			checkout = real
		}
		d := filepath.Join(checkout, ".safe-dev-roots")
		return Roots{
			Home: filepath.Join(d, "home"), Config: filepath.Join(d, "config"), Data: filepath.Join(d, "data"),
			Bin: filepath.Join(d, "bin"), Completions: filepath.Join(d, "completions"), Cache: filepath.Join(d, "cache"),
			Zshrc: filepath.Join(d, "home", ".zshrc"), Source: "dev-checkout",
		}, nil
	}
	r, err := Read(file)
	if err != nil {
		return Roots{}, err
	}
	binReal, dirReal := resolve(r.Bin), resolve(dir)
	if layout == "installed" {
		if binReal != dirReal {
			return Roots{}, refuse("%s names bin=%s, which is not the directory it is in (%s)", file, r.Bin, dir)
		}
	} else {
		if binReal == dirReal {
			return Roots{}, refuse("%s names the checkout's own bin/ as bin", file)
		}
		r.Source = "dev-record"
	}
	return r, nil
}

// Read parses the record in file, whatever directory it speaks of.
func Read(file string) (Roots, error) {
	// A record is a regular file, checked BEFORE it is opened (opening a FIFO would block for ever), read whole under one bound of 4096 bytes, and written with newline line ends only: the
	// same three rules, in the same order, as the bash reader (tests/contract/roots_record.sh holds the four readers to each other).
	fi, err := os.Lstat(file)
	if err != nil {
		return Roots{}, refuse("%s cannot be read", file)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return Roots{}, refuse("%s is a symbolic link", file)
	}
	if !fi.Mode().IsRegular() {
		return Roots{}, refuse("%s cannot be read", file)
	}
	f, err := os.Open(file)
	if err != nil {
		return Roots{}, refuse("%s cannot be read", file)
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return Roots{}, refuse("%s cannot be read", file)
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxRecordBytes+1))
	if err != nil {
		return Roots{}, refuse("%s cannot be read", file)
	}
	if len(raw) > MaxRecordBytes {
		return Roots{}, refuse("%s is larger than %d bytes", file, MaxRecordBytes)
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return Roots{}, refuse("%s has a NUL byte", file)
	}
	if bytes.IndexByte(raw, '\r') >= 0 {
		return Roots{}, refuse("%s has a carriage return (a record is written with newline line ends)", file)
	}
	vals := map[string]string{}
	first := true
	text := string(raw)
	for len(text) > 0 {
		var line string
		if i := strings.IndexByte(text, '\n'); i >= 0 {
			line, text = text[:i], text[i+1:]
		} else {
			line, text = text, ""
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return Roots{}, refuse("%s has a line that is not key=value", file)
		}
		if first {
			first = false
			if key != "schema" || val != "1" {
				return Roots{}, refuse("%s does not start with schema=1", file)
			}
			continue
		}
		known := false
		for _, k := range Keys {
			known = known || k == key
		}
		if !known {
			return Roots{}, refuse("%s names an unknown key '%s'", file, key)
		}
		if _, dup := vals[key]; dup {
			return Roots{}, refuse("%s names '%s' twice", file, key)
		}
		if !strings.HasPrefix(val, "/") {
			return Roots{}, refuse("%s names a path that is not absolute for '%s'", file, key)
		}
		vals[key] = val
	}
	if first {
		return Roots{}, refuse("%s is empty", file)
	}
	for _, k := range Keys {
		if _, ok := vals[k]; !ok {
			return Roots{}, refuse("%s does not name '%s'", file, k)
		}
	}
	return Roots{
		Home: vals["home"], Config: vals["config"], Data: vals["data"], Bin: vals["bin"],
		Completions: vals["completions"], Cache: vals["cache"], Zshrc: vals["zshrc"], Source: "record", Record: file,
	}, nil
}

// Text is the record as the installer writes it.
func (r Roots) Text() string {
	text := "schema=1\n"
	for _, key := range Keys {
		text += key + "=" + r.Get(key) + "\n"
	}
	return text
}

// ZshCompletions is where the releases that shipped a zsh completion put it.
const ZshCompletions = ".local/share/zsh/site-functions"

// Defaults are the roots of an installation in a home that names no other.
func Defaults(home string) Roots {
	at := func(name string) string { return filepath.Join(home, name) }
	return Roots{
		Home: home, Config: at(".config/safe"), Data: at(".local/share/safe"), Bin: at(".local/bin"),
		Completions: at(".local/share/bash-completion/completions"), Cache: at(".cache/safe"), Zshrc: at(".zshrc"),
	}
}

func (r *Roots) at(key string) *string {
	switch key {
	case "home":
		return &r.Home
	case "config":
		return &r.Config
	case "data":
		return &r.Data
	case "bin":
		return &r.Bin
	case "completions":
		return &r.Completions
	case "cache":
		return &r.Cache
	case "zshrc":
		return &r.Zshrc
	}
	return new(string)
}

// Get returns a root by its key in the record.
func (r Roots) Get(key string) string { return *r.at(key) }

// Set changes a root by its key in the record.
func (r *Roots) Set(key, path string) { *r.at(key) = path }

// Differing names the roots that are not the defaults of a home. The zsh
// directory of earlier releases is still a default of theirs.
func (r Roots) Differing(home string) []string {
	want := Defaults(home)
	keys := []string{}
	for _, key := range Keys {
		if Same(r.Get(key), want.Get(key)) || key == "completions" && Same(r.Completions, filepath.Join(home, ZshCompletions)) {
			continue
		}
		keys = append(keys, key)
	}
	return keys
}

// Same reports whether two paths lead to one place, existing or not.
func Same(a, b string) bool { return resolve(a) == resolve(b) }

// Within reports whether path leads to dir or below it.
func Within(path, dir string) bool {
	path, dir = resolve(path), resolve(dir)
	return path == dir || strings.HasPrefix(path, strings.TrimSuffix(dir, "/")+"/")
}

// resolve is readlink -f: symbolic links resolved as far as the path exists.
func resolve(p string) string {
	p = filepath.Clean(p)
	rest := ""
	for {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(real, rest)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return filepath.Join(p, rest)
		}
		rest = filepath.Join(filepath.Base(p), rest)
		p = parent
	}
}

// IsRefusal reports whether err is a Refusal.
func IsRefusal(err error) bool { var r *Refusal; return errors.As(err, &r) }
