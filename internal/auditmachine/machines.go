// Package auditmachine resolves the auditor's targets and execution plans.
package auditmachine

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/strictjson"
)

type Machine struct {
	Name, Kind, Host, Root string
	Configured             bool
}

type Machines struct {
	order  []string
	byName map[string]Machine
}

func readRegular(file string, flags int) ([]byte, error) {
	f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NONBLOCK|flags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	return io.ReadAll(f)
}

func text(raw json.RawMessage) (string, error) {
	var s string
	if len(raw) == 0 {
		return "", nil
	}
	if err := json.Unmarshal(raw, &s); err != nil || strings.ContainsRune(s, 0) {
		return "", os.ErrInvalid
	}
	return s, nil
}

func Load(file string) (Machines, error) {
	raw, err := readRegular(file, 0)
	if errors.Is(err, os.ErrNotExist) {
		// Read-only callers may have no initialized configuration.
		raw = []byte(`{"machines":{"local":{"type":"local"}}}`)
	} else if err != nil {
		return Machines{}, err
	}
	return parseMachines(raw)
}

// Decode members in document order. Sorting a map would change both --all
// and which local machine a command selects by default.
func parseMachines(raw []byte) (Machines, error) {
	var ms Machines
	doc, err := strictjson.ParseObject(raw)
	if err != nil || !utf8.Valid(raw) {
		return ms, os.ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(doc["machines"]))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return ms, os.ErrInvalid
	}
	ms.byName = make(map[string]Machine)
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		if err != nil || !ok || name == "" || strings.ContainsAny(name, "\x00\r\n") {
			return Machines{}, os.ErrInvalid
		}
		var fields map[string]json.RawMessage
		if err := dec.Decode(&fields); err != nil || fields == nil {
			return Machines{}, os.ErrInvalid
		}
		m := Machine{Name: name, Configured: true}
		if m.Kind, err = text(fields["type"]); err != nil {
			return Machines{}, err
		}
		if m.Host, err = text(fields["host"]); err != nil {
			return Machines{}, err
		}
		if m.Root, err = text(fields["scan_root"]); err != nil {
			return Machines{}, err
		}
		ms.byName[name] = m
		ms.order = append(ms.order, name)
	}
	return ms, nil
}

func (ms Machines) Lookup(name string) Machine {
	if m, ok := ms.byName[name]; ok {
		return m
	}
	return Machine{Name: name, Kind: "ssh", Host: name}
}

func (ms Machines) Local() string {
	for _, name := range ms.order {
		if ms.byName[name].Kind == "local" {
			return name
		}
	}
	return "local"
}

func (ms Machines) Counts() (int, int, int) {
	local, ssh := 0, 0
	for _, m := range ms.byName {
		switch m.Kind {
		case "local":
			local++
		case "ssh":
			ssh++
		}
	}
	return len(ms.order), local, ssh
}

// Targets preserves explicit repetitions and order. The setup command's
// positional target is one name, even when it contains a comma.
func (ms Machines) Targets(args []string) ([]Machine, error) {
	names := []string{ms.Local()}
	all := false
	for len(args) > 0 {
		switch args[0] {
		case "--all":
			all = true
		case "--machine", "--one":
			if len(args) < 2 {
				return nil, os.ErrInvalid
			}
			if args[0] == "--one" {
				names = []string{args[1]}
			} else if args[1] == "" {
				names = []string{ms.Local()}
			} else {
				names = strings.Split(strings.TrimSuffix(args[1], ","), ",")
			}
			args = args[1:]
		default:
			return nil, os.ErrInvalid
		}
		args = args[1:]
	}
	if all {
		names = ms.order
	}
	var targets []Machine
	for _, name := range names {
		if name == "" || strings.ContainsAny(name, "\x00\r\n") {
			return nil, os.ErrInvalid
		}
		targets = append(targets, ms.Lookup(name))
	}
	return targets, nil
}
