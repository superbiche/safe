package runprobe

import (
	"bytes"
	"os"
	"os/exec"

	"github.com/superbiche/safe/internal/roots"
)

// Never inherit the caller's keyring, executable search path or agent options.
// Leave signing in the operator's process group for pinentry. GPG receives
// only the prepared export on stdin. The operator's gpg.conf selects defaults.
func SignHostExport(r roots.Roots, keyring, key string, document []byte) ([]byte, error) {
	args := []string{"--homedir", keyring, "--armor", "--detach-sign"}
	if key != "" {
		args = append(args, "--local-user", key)
	}
	cmd := exec.Command("/usr/bin/gpg", append(args, "--output", "-", "--", "-")...)
	cmd.Env = environment(r)
	cmd.Stdin = bytes.NewReader(document)
	sig, err := cmd.Output()
	if err != nil || !bytes.HasPrefix(sig, []byte("-----BEGIN PGP SIGNATURE-----")) || !bytes.HasSuffix(bytes.TrimSpace(sig), []byte("-----END PGP SIGNATURE-----")) {
		return nil, os.ErrInvalid
	}
	return sig, nil
}
