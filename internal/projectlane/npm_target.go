package projectlane

import (
	"encoding/json"
	"strings"
)

// NPMPlatformMatches checks an explicit Go OS/architecture target against
// npm manifest constraints. Only constraints declared by the publisher are
// tested. A collector has no evidence about the target's Linux C library.
func NPMPlatformMatches(platform string, os, cpu, libc json.RawMessage) bool {
	system, arch, ok := strings.Cut(platform, "/")
	if !ok || system == "" || arch == "" {
		return false
	}
	if system == "windows" {
		system = "win32"
	}
	switch arch {
	case "amd64":
		arch = "x64"
	case "386":
		arch = "ia32"
	case "ppc64le":
		arch = "ppc64"
	case "mipsle":
		arch = "mipsel"
	}
	if system == "linux" && len(libc) != 0 {
		items := stringList(libc)
		if len(items) != 1 || items[0] != "any" {
			return false
		}
	}
	return declaredTarget(os, system) && declaredTarget(cpu, arch)
}

// On the installation path an unreadable constraint keeps an entry in
// scope. When qualifying an optional binary we need a positive match.
func declaredTarget(raw json.RawMessage, value string) bool {
	if len(raw) == 0 {
		return true
	}
	list := stringList(raw)
	if len(list) == 0 {
		return false
	}
	for _, v := range list {
		name := strings.TrimPrefix(v, "!")
		if name == "" || strings.ContainsAny(name, "! \t\r\n") {
			return false
		}
	}
	return constraintListMatches(list, value)
}
