package runprobe

import (
	"bytes"
	"os"
	"os/exec"

	"github.com/superbiche/safe/internal/roots"
)

// SignExport signs a prepared export. GPG never inherits the caller's keyring,
// executable search path or agent options, and stays in the operator's process
// group. It finds the terminal where pinentry asks for a passphrase or a PIN by
// its stdin alone, so the document comes on another descriptor. The operator's
// gpg.conf selects the defaults.
func SignExport(r roots.Roots, keyring, key string, document []byte) ([]byte, error) {
	args := []string{"--homedir", keyring, "--armor", "--detach-sign"}
	if key != "" {
		args = append(args, "--local-user", key)
	}
	read, write, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer read.Close()
	defer write.Close()
	cmd := exec.Command(tool("gpg"), append(args, "--output", "-", "--", "/dev/fd/3")...)
	cmd.Env = environment(r)
	cmd.Stdin = os.Stdin
	cmd.ExtraFiles = []*os.File{read}
	var sig bytes.Buffer
	cmd.Stdout = &sig
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	read.Close() // a GPG that stops early must not leave the writer waiting
	_, sent := write.Write(document)
	write.Close()
	if cmd.Wait() != nil || sent != nil || !bytes.HasPrefix(sig.Bytes(), []byte("-----BEGIN PGP SIGNATURE-----")) || !bytes.HasSuffix(bytes.TrimSpace(sig.Bytes()), []byte("-----END PGP SIGNATURE-----")) {
		return nil, os.ErrInvalid
	}
	return sig.Bytes(), nil
}
