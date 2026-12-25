package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/runstore"
)

type packageRequest struct {
	kind, name, version string
	explicit, noInstall bool
}

type packageRoute struct {
	tier, detail string
	skippedPin   bool
}

func packageBlocked(dir, kind, name string) (bool, error) {
	raw, err := exportSnapshot(dir + "/blocked.json")
	if err != nil {
		return false, err
	}
	return runstore.Blocked(raw, name, kind == "uv" || kind == "pipx")
}

func packagePin(dir, name string) (string, bool, error) {
	raw, err := exportSnapshot(dir + "/host-allow.json")
	if err != nil {
		return "", false, err
	}
	return runstore.ExecutionPin(raw, name)
}

// Search the physical directory chain. Keep the .bin path, including a
// symlink at the leaf, so sibling executables remain first on PATH.
func localProjectBin(name string) (string, error) {
	dir, err := syscall.Getwd()
	if err != nil {
		return "", err
	}
	for {
		path := filepath.Join(dir, "node_modules", ".bin", name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && syscall.Access(path, 1) == nil {
			return path, nil
		}
		if dir == "/" {
			return "", nil
		}
		dir = filepath.Dir(dir)
	}
}

// Consult only the stores needed for the selected tier. In particular a
// local project command never needs host pins or sandbox history.
func (p packageRequest) decide(dir string) packageRoute {
	if blocked, err := packageBlocked(dir, p.kind, p.name); err != nil {
		return packageRoute{tier: "block-error"}
	} else if blocked {
		return packageRoute{tier: "blocked"}
	}
	if !p.explicit && (p.kind == "npm" || p.kind == "bun") && !strings.Contains(p.name, "/") {
		if path, err := localProjectBin(p.name); err != nil {
			return packageRoute{tier: "cwd-error"}
		} else if path != "" {
			return packageRoute{tier: "local", detail: path}
		}
	}
	if p.noInstall {
		return packageRoute{tier: "no-install"}
	}
	pin, present, err := packagePin(dir, p.name)
	if p.kind == "npm" {
		if err != nil {
			return packageRoute{tier: "host-error"}
		}
		if present {
			if p.explicit && p.version != "latest" && p.version != pin {
				return packageRoute{tier: "mismatch", detail: pin}
			}
			return packageRoute{tier: "host", detail: pin}
		}
	}
	known, err := runconfig.SandboxKnown(dir+"/sandbox-known.json", p.name)
	route := packageRoute{tier: "unknown", skippedPin: present}
	if err != nil {
		route.tier = "known-error"
	} else if known {
		route.tier = "known"
	}
	return route
}
