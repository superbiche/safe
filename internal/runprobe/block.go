package runprobe

import (
	"io"
	"os/exec"

	"github.com/superbiche/safe/internal/runconfig"
)

// Blocklist downloads one literal URL. Keep curl in the foreground process
// group like the shell client, with no caller stdin, environment or curlrc.
func Blocklist(config, url string) ([]byte, error) {
	cfg, err := runconfig.Read(config)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("/usr/bin/curl", "-q", "-fsSL", "--globoff", "--", url)
	cmd.Env = append([]string{"PATH=" + systemPath, "LC_ALL=C"}, registryEnv(cfg)...)
	cmd.Stderr = io.Discard
	body, err := cmd.Output()
	if err != nil {
		// Even a truncated response may be a valid newline list.
		return nil, err
	}
	return body, nil
}
