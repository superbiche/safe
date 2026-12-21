package main

import (
	"io"
	"strconv"

	"github.com/superbiche/safe/internal/runcli"
)

func runSandboxPlan(mode, kind string, in io.Reader, out io.Writer) int {
	switch kind {
	case "npm", "bun", "uv", "pipx":
	default:
		return 2
	}
	f, ok := toolFields(in)
	if !ok {
		return 3
	}
	reply := []string{mode, kind}
	switch mode {
	case "--spec", "--package":
		if len(f) != 1 {
			return 3
		}
		p := runcli.ParseSpec(kind, f[0])
		reply = append(reply, p.Role, p.Name)
		// Older runners expect only the role and name. Never echo the version.
		if mode == "--spec" {
			reply = append(reply, strconv.Itoa(len(p.RawName)))
		}
	case "--install":
		if kind != "npm" {
			return 2
		}
		p := runcli.ParseInstall(f)
		reply = appendBits(reply, p.Scripts, p.Strict, p.Write, p.Network, p.Secrets, p.Proxy)
		for _, pkg := range p.Packages {
			reply = append(reply, pkg.Role, pkg.Name)
		}
	case "--sandbox":
		if len(f) != 12 {
			return 3
		}
		for _, bit := range f[3:7] {
			if bit != "0" && bit != "1" {
				return 3
			}
		}
		for _, limit := range f[7:] {
			if limit == "" {
				return 3
			}
		}
		s := runcli.Sandbox{Kind: kind, Node: f[0], Python: f[1], Engines: f[2],
			Write: f[3] == "1", Network: f[4] == "1", Proxy: f[5] == "1", TTY: f[6] == "1",
			PIDs: f[7], Memory: f[8], CPUs: f[9], NoFile: f[10], Timeout: f[11]}
		mount, args := s.Arguments()
		reply = append(reply, s.Image(), mount)
		reply = append(reply, args...)
	default:
		return 2
	}
	return writeToolFields(out, reply)
}
