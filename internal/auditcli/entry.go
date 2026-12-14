package auditcli

import (
	"fmt"
	"os"
	"strconv"
)

// Entry describes a validated invocation. The option list contains names
// only. The shell binds each operation to its original argument so a reply
// cannot supply a path or grant consent. Repeats retain their order.
type Entry struct {
	Plan
	Options []string
	Stores  string
	Body    string
}

func ParseEntry(argv []string, version string) (Entry, error) {
	var e Entry
	noInit := false
options:
	for len(argv) > 0 {
		flag := argv[0]
		n := 1
		switch flag {
		case "--no-init":
			noInit = true
		case "--socket-consent":
		case "--result-out", "--artifact-lockfile":
			if len(argv) < 2 {
				return Entry{}, fmt.Errorf("%s needs a file", flag)
			}
			n = 2
		case "--scratch":
			if len(argv) < 2 || !directory(argv[1]) {
				return Entry{}, fmt.Errorf("--scratch needs a directory")
			}
			n = 2
		case "--socket-budget", "--fresh-budget":
			if len(argv) < 2 || !validBudget(argv[1]) {
				return Entry{}, fmt.Errorf("%s needs 1..99999 seconds", flag)
			}
			n = 2
		default:
			break options
		}
		e.Options = append(e.Options, flag)
		argv = argv[n:]
	}
	p, err := Dispatch(argv)
	if err != nil {
		return Entry{}, err
	}
	e.Plan = p
	switch {
	case noInit || p.Startup == "probe" || p.Startup == "evidence":
		e.Stores = "skip"
	case p.Startup == "batch":
		e.Stores = "batch"
	default:
		e.Stores = "all"
	}
	switch p.Command {
	case "help":
		e.Body = Help
	case "capabilities":
		e.Body = Capabilities(version, len(argv) > 1)
	}
	return e, nil
}

func directory(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func validBudget(s string) bool {
	if len(s) == 0 || len(s) > 5 || s[0] == '0' {
		return false
	}
	_, err := strconv.ParseUint(s, 10, 32)
	return err == nil
}
