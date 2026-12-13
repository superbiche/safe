package auditmachine

import "os"

// Next requests only the next necessary probe or action. In particular,
// a successful direct run never probes local tools, and an interruption
// never starts a second strategy.
func Next(kind, mode, step string, status int) (string, error) {
	if (kind != "local" && kind != "ssh") || (mode != "deps" && mode != "source" && mode != "full") || status < 0 || status > 255 {
		return "", os.ErrInvalid
	}
	if step == "start" && status == 0 {
		if kind == "local" {
			return "local-direct", nil
		}
		if mode != "full" {
			return "ssh-stage-local", nil
		}
		return "remote-ready", nil
	}
	if kind != "ssh" || mode != "full" {
		return "", os.ErrInvalid
	}
	switch step {
	case "remote-ready", "ssh-remote-direct", "local-ready", "ssh-remote-tunneled":
		if status >= 130 {
			return "finish", nil
		}
	default:
		return "", os.ErrInvalid
	}
	switch step {
	case "remote-ready":
		if status == 0 {
			return "ssh-remote-direct", nil
		}
		return "local-ready", nil
	case "local-ready":
		if status == 0 {
			return "ssh-remote-tunneled", nil
		}
	case "ssh-remote-direct":
		if status != 0 {
			return "local-ready", nil
		}
		return "finish", nil
	case "ssh-remote-tunneled":
		if status == 0 {
			return "finish", nil
		}
	}
	return "ssh-stage-local", nil
}
