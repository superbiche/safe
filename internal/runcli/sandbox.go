package runcli

import "regexp"

var (
	oldNode = regexp.MustCompile(`(^|[^0-9])(18|19|20|21|22|23)([^0-9]|$)`)
	newNode = regexp.MustCompile(`(^|[^0-9])(24|25|26)([^0-9]|$)`)
)

// Sandbox receives the runner's sanitized limits. Image references, the
// mount source, the program and the environment stay in the launcher.
type Sandbox struct {
	Kind, Node, Python, Engines         string
	Write, Network, Proxy, TTY          bool
	PIDs, Memory, CPUs, NoFile, Timeout string
}

func (s Sandbox) Image() string {
	switch s.Kind {
	case "npm":
		if s.Node == "22" || (oldNode.MatchString(s.Engines) && !newNode.MatchString(s.Engines)) {
			return "npm-alt"
		}
	case "uv", "pipx":
		if s.Python == "312" {
			return s.Kind + "-alt"
		}
	}
	return s.Kind
}

// Arguments returns a work mount mode followed by the common Podman
// arguments in launch order. Only explicit network + proxy opts in.
func (s Sandbox) Arguments() (string, []string) {
	mount := "ro"
	if s.Write {
		mount = "rw"
	}
	var args []string
	if s.TTY {
		args = append(args, "-it")
	}
	if !s.Network {
		args = append(args, "--network=none")
	}
	args = append(args, "--cap-drop=ALL", "--security-opt=no-new-privileges", "--read-only",
		"--tmpfs", "/tmp:rw,size=512m", "--tmpfs", "/root:rw,size=256m",
		"--pids-limit="+s.PIDs, "--memory="+s.Memory, "--cpus="+s.CPUs,
		"--ulimit", "nofile="+s.NoFile, "--timeout="+s.Timeout)
	if !s.Network || !s.Proxy {
		args = append(args, "--http-proxy=false")
	}
	return mount, args
}
