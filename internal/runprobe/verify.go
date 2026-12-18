package runprobe

import (
	"bytes"
	"context"
	"os"
	"slices"
	"time"

	"github.com/superbiche/safe/internal/gpgstatus"
	"github.com/superbiche/safe/internal/roots"
)

// Keyring contains only public keys exported by full pinned fingerprint.
// Its lifetime is one follow command. Sync-directory files are never
// passed to GPG, and the caller parses the same bytes GPG received.
type Keyring struct {
	root   roots.Roots
	dir    string
	loaded []string
}

func (k *Keyring) Close() { os.RemoveAll(k.dir) }

func (k *Keyring) gpg(input []byte, local bool, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	flags := []string{"--no-options", "--batch", "--no-autostart", "--no-auto-key-retrieve", "--auto-key-locate", "clear"}
	if !local {
		flags = append(flags, "--homedir", k.dir)
	}
	cmd := Command(ctx, k.root, "/usr/bin/gpg", append(flags, args...)...)
	cmd.Stdin = bytes.NewReader(input)
	return cmd.Output()
}

func NewKeyring(r roots.Roots, signers []string) (*Keyring, error) {
	if r.Cache == "" {
		return nil, os.ErrInvalid
	}
	tmp := r.Cache + "/tmp"
	if err := os.MkdirAll(tmp, 0700); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(tmp, "follow-")
	if err != nil {
		return nil, err
	}
	k := &Keyring{root: r, dir: dir}
	for _, fp := range signers {
		if !gpgstatus.ValidFingerprint(fp) {
			continue
		}
		key, err := k.gpg(nil, true, "--export", fp)
		if err != nil || len(key) == 0 {
			continue
		}
		listing, err := k.gpg(key, false, "--with-colons", "--show-keys")
		if err != nil || gpgstatus.ExportedPrimary(string(listing)) != fp {
			continue
		}
		if _, err = k.gpg(key, false, "--import"); err == nil {
			k.loaded = append(k.loaded, fp)
		}
	}
	return k, nil
}

func (k *Keyring) Verify(doc, signature []byte) string {
	if len(k.loaded) == 0 || len(signature) == 0 || len(doc) == 0 {
		return ""
	}
	sig := k.dir + "/detached.asc"
	if err := os.WriteFile(sig, signature, 0600); err != nil {
		return ""
	}
	status, err := k.gpg(doc, false, "--status-fd", "1", "--verify", sig, "-")
	if err != nil {
		return ""
	}
	primary := gpgstatus.VerifiedPrimary(string(status), false)
	if !slices.Contains(k.loaded, primary) {
		return ""
	}
	return primary
}

// LocalPrimary admits the same exported primary as the verifier. A
// subkey lookup supplies a hint only and never selects a signer to pin.
func LocalPrimary(r roots.Roots, fp string) (hint string, verified bool) {
	if !gpgstatus.ValidFingerprint(fp) {
		return "", false
	}
	k, err := NewKeyring(r, []string{fp})
	if err != nil {
		return "", false
	}
	defer k.Close()
	if slices.Contains(k.loaded, fp) {
		return "", true
	}
	listing, err := k.gpg(nil, true, "--with-colons", "--list-keys", fp)
	if err != nil {
		return "", false
	}
	return gpgstatus.SubkeyPrimary(string(listing), fp), false
}
