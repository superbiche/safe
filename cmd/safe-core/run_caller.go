package main

import "os"

// callerValue reads a variable of the runner's caller: its PATH, where the
// runners to link and the tools to report are found, and its proxies, which an
// explicitly networked sandbox may take. The runner program replaces it with
// the environment it set aside at its start; the process environment it reads
// otherwise is what the shell gave a safe-core command.
var callerValue = os.Getenv

// sandboxProxies are the caller's proxy settings for a sandbox that asked for
// both the network and the proxies. A sandbox that did not gets none of them.
func sandboxProxies(network, proxy bool) []string {
	if !network || !proxy {
		return nil
	}
	var env []string
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"} {
		if value := callerValue(name); value != "" {
			env = append(env, name+"="+value)
		}
	}
	return env
}
