package auditmachine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/auditfiles"
)

// ScanCommand holds a single invocation. The original project spelling goes
// to the runner, even when it names a path on a different machine.
type ScanCommand struct {
	Mode, Project, Result                         string
	Verbose, NoCache, AllowMissing, FilterPrivate bool
	LocalGrypeDB                                  bool
	Requirements                                  []string
	Targets                                       []Machine
}

// ParseScan resolves syntax and local paths before consulting machines.json.
// An option consumes its next argument literally, even if it looks like a
// flag. Target ordering and --all precedence belong to Machines.Targets.
func ParseScan(command string, args []string, machinesFile string) (ScanCommand, error) {
	var c ScanCommand
	repo := command == "repo-audit"
	if !repo && command != "machine-audit" {
		return c, os.ErrInvalid
	}
	var selectors []string
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		switch {
		case arg == "--verbose":
			c.Verbose = true
		case arg == "--no-cache":
			c.NoCache = true
		case arg == "--allow-missing-tools":
			c.AllowMissing = true
		case arg == "--deps-only" || arg == "--full":
			if c.Mode != "" {
				return c, errors.New("scan mode flags are mutually exclusive")
			}
			c.Mode = "deps"
			if arg == "--full" {
				c.Mode = "full"
			}
		case repo && arg == "--grype-local-db":
			c.LocalGrypeDB = true
		case repo && arg == "--filter-private-npm":
			c.FilterPrivate = true
		case repo && (arg == "--all" || arg == "--machine"):
			return c, errors.New("repo-audit audits one project on this machine; for a project on another host use: safe audit machine-audit --project <path> --machine <name>")
		case repo && arg == "--project":
			return c, errors.New("repo-audit takes the project path as its argument: safe audit repo-audit [<path>]")
		case arg == "--all":
			selectors = append(selectors, arg)
		case arg == "--machine" || arg == "--project" || arg == "--result-out" || arg == "--pip-requirement":
			if len(args) == 0 {
				if arg == "--machine" {
					return c, errors.New("--machine requires a comma-separated list")
				}
				return c, fmt.Errorf("%s requires a path", arg)
			}
			value := args[0]
			args = args[1:]
			switch arg {
			case "--machine":
				selectors = append(selectors, arg, value)
			case "--project":
				c.Project = value
			case "--result-out":
				c.Result = value
			case "--pip-requirement":
				c.Requirements = append(c.Requirements, value)
			}
		case strings.HasPrefix(arg, "--pip-requirement="):
			value := strings.TrimPrefix(arg, "--pip-requirement=")
			if value == "" {
				return c, errors.New("--pip-requirement requires a path")
			}
			c.Requirements = append(c.Requirements, value)
		case repo && !strings.HasPrefix(arg, "--"):
			if c.Project != "" {
				return c, errors.New("repo-audit takes a single project path")
			}
			c.Project = arg
		default:
			return c, fmt.Errorf("unknown %s flag: %s", command, arg)
		}
	}
	if c.Mode == "" {
		c.Mode = "source"
	}
	if repo {
		if c.Project == "" {
			c.Project = "."
		}
		if info, err := os.Stat(c.Project); err != nil || !info.IsDir() {
			return c, fmt.Errorf("repo-audit target is not a directory: %s", c.Project)
		}
		for i, name := range c.Requirements {
			resolved, err := requirement(c.Project, name)
			if err != nil {
				return c, err
			}
			c.Requirements[i] = resolved
		}
	}
	if c.Result != "" {
		if err := auditfiles.ValidateResult(c.Result); err != nil {
			return c, err
		}
	}
	var err error
	c.Targets, err = commandTargets(machinesFile, selectors)
	return c, err
}

func commandTargets(machinesFile string, selectors []string) ([]Machine, error) {
	ms, err := Load(machinesFile)
	var targets []Machine
	if err == nil {
		targets, err = ms.Targets(selectors)
	}
	if err != nil {
		return nil, fmt.Errorf("cannot resolve machines from %s", machinesFile)
	}
	if len(targets) == 0 {
		return nil, errors.New("no target machines resolved")
	}
	return targets, nil
}

// Resolve a repo requirement once for both the cache and the adapter.
// Join without cleaning the requirement first. A symlink before ".."
// must be traversed before moving up to the parent.
func requirement(project, name string) (string, error) {
	path := name
	if name == "" || syscall.Access(project, 1) != nil {
		return "", fmt.Errorf("--pip-requirement path cannot be resolved: %s", name)
	}
	if !filepath.IsAbs(name) {
		base, err := filepath.Abs(project)
		if err != nil {
			return "", fmt.Errorf("--pip-requirement path cannot be resolved: %s", name)
		}
		path = base + "/" + name
	}
	canonical, err := filepath.EvalSymlinks(path)
	if err == nil {
		if info, err := os.Stat(canonical); err == nil && info.Mode().IsRegular() && syscall.Access(canonical, 4) == nil {
			return canonical, nil
		}
	}
	return "", fmt.Errorf("--pip-requirement file cannot be read: %s", name)
}
