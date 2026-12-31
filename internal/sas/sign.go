package sas

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"
)

// A restricted DSSE v1 profile. A consumer has one independent public key.
// keyid is only a consistency check. It can never select a key or a URL.
// https://github.com/dsse-lf/dsse/blob/master/protocol.md
const payloadType = "application/vnd.safe.sas.v1+json"

type envelope struct {
	Type       string      `json:"payloadType"`
	Payload    string      `json:"payload"`
	Signatures []signature `json:"signatures"`
}

type signature struct {
	ID    string `json:"keyid"`
	Value string `json:"sig"`
}

func pae(kind string, body []byte) []byte {
	return append(fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(kind), kind, len(body)), body...)
}

// Generate creates a new, private directory. It never replaces existing keys.
// The public part is the only file a consumer needs.
func Generate(dir string) error {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	publicDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	if err = os.Mkdir(dir, 0700); err != nil {
		return errors.New("Sas key directory must be new and have a writable parent")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errors.New("cannot open the new Sas key directory")
	}
	defer root.Close()
	write := func(name, typ string, data []byte) error {
		f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return errors.New("cannot create Sas key file")
		}
		err = pem.Encode(f, &pem.Block{Type: typ, Bytes: data})
		if closeErr := f.Close(); err != nil || closeErr != nil {
			_ = root.Remove(name)
			return errors.New("could not write Sas key file")
		}
		return nil
	}
	if err = write("public.pem", "PUBLIC KEY", publicDER); err != nil {
		return err
	}
	return write("private.pem", "PRIVATE KEY", privateDER)
}

func parseKey(raw []byte, kind string) ([]byte, error) {
	block, tail := pem.Decode(raw)
	if block == nil || block.Type != kind || len(tail) != 0 || len(block.Headers) != 0 {
		return nil, errors.New("expected a single Sas Ed25519 PEM key")
	}
	return block.Bytes, nil
}

func PublicKey(raw []byte) (ed25519.PublicKey, error) {
	der, err := parseKey(raw, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKIXPublicKey(der)
	pub, ok := key.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, errors.New("invalid Sas Ed25519 public key")
	}
	return pub, nil
}

func Sign(s Snapshot, w Watch, privatePEM []byte, now time.Time, public Public) ([]byte, error) {
	if !s.Matches(w) {
		return nil, errors.New("observation does not match the signing watchlist")
	}
	if err := s.Validate(now, public); err != nil {
		return nil, err
	}
	body, err := canonical(s)
	if err != nil {
		return nil, err
	}
	der, err := parseKey(privatePEM, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	priv, ok := key.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, errors.New("invalid Sas Ed25519 signing key")
	}
	sig := signature{ID: Digest(priv.Public().(ed25519.PublicKey)), Value: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, pae(payloadType, body)))}
	raw, err := json.Marshal(envelope{Type: payloadType, Payload: base64.StdEncoding.EncodeToString(body), Signatures: []signature{sig}})
	if err != nil || len(raw) > MaxDocument {
		return nil, errors.New("signed Sas envelope exceeds its size limit")
	}
	return raw, nil
}

// Verified is produced only by Verify and Newest, after every check.
// No consumer should treat an unsigned observation (including a re-encoded
// human-readable report) as evidence.
type Verified struct {
	snapshot Snapshot
	digest   string
	keyID    string
}

func (v Verified) Digest() string { return v.digest }
func (v Verified) KeyID() string  { return v.keyID }

// authenticate checks the signer, the signature and the canonical payload
// only. Its snapshot can be expired, protected or under an unknown policy and
// is never evidence before Validate.
func authenticate(raw []byte, key ed25519.PublicKey) (Snapshot, string, error) {
	var e envelope
	invalid := errors.New("unverified Sas envelope or unexpected signer")
	if len(key) != ed25519.PublicKeySize || Decode(raw, &e) != nil || e.Type != payloadType || len(e.Signatures) != 1 || e.Signatures[0].ID != Digest(key) {
		return Snapshot{}, "", invalid
	}
	body, err := base64.StdEncoding.Strict().DecodeString(e.Payload)
	if err != nil || base64.StdEncoding.EncodeToString(body) != e.Payload {
		return Snapshot{}, "", invalid
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(e.Signatures[0].Value)
	if err != nil || base64.StdEncoding.EncodeToString(sig) != e.Signatures[0].Value || !ed25519.Verify(key, pae(e.Type, body), sig) {
		return Snapshot{}, "", invalid
	}
	s, err := parseCanonical(body)
	if err != nil {
		return Snapshot{}, "", err
	}
	return s, Digest(body), nil
}

func Verify(raw []byte, key ed25519.PublicKey, platform string, now time.Time, public Public) (Verified, error) {
	s, digest, err := authenticate(raw, key)
	if err != nil {
		return Verified{}, err
	}
	if s.Platform != platform {
		return Verified{}, errors.New("Sas platform does not match this host")
	}
	if err := s.Validate(now, public); err != nil {
		return Verified{}, err
	}
	return Verified{snapshot: s, digest: digest, keyID: Digest(key)}, nil
}
