package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"reflect"
	"slices"
	"time"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/runstore"
	"github.com/superbiche/safe/internal/strictjson"
)

// This format has no route into the host, script, or registry trust stores.
// Pins are local configuration. Neither the sync directory nor the signed
// document supplies a key, a destination, or a command to execute.
const installSchema = "safe-install-decisions/1"

type installStatement struct {
	Schema     string                     `json:"schema"`
	Origin     string                     `json:"origin"`
	Generation int64                      `json:"generation"`
	Decisions  []runstore.InstallDecision `json:"decisions"`
}

type installEnvelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

type installPeers map[string]ed25519.PublicKey

func readInstallPeers(r roots.Roots) (installPeers, error) {
	file := r.Config + "/run/install-peers.json"
	raw, err := readReportFile(file)
	if os.IsNotExist(err) {
		return nil, nil
	}
	var pins installPeers
	if err != nil || strictjson.ExactDocument(raw) != nil || json.Unmarshal(raw, &pins) != nil || pins == nil {
		return nil, os.ErrInvalid
	}
	seen := map[string]bool{}
	for host, key := range pins {
		if !privtrust.ValidHost(host) || len(key) != ed25519.PublicKeySize || seen[string(key)] {
			return nil, os.ErrInvalid
		}
		seen[string(key)] = true
	}
	return pins, nil
}

func installPath(r roots.Roots, host string) string {
	return r.Home + "/Sync/state/safe/install-decisions." + host + ".json"
}

func verifyInstall(raw []byte, host string, key ed25519.PublicKey) (installStatement, error) {
	var env installEnvelope
	var doc installStatement
	if strictjson.ExactDocument(raw) != nil || json.Unmarshal(raw, &env) != nil ||
		len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, env.Payload, env.Signature) ||
		json.Unmarshal(env.Payload, &doc) != nil || doc.Origin != host || doc.Schema != installSchema ||
		doc.Generation <= 0 || doc.Decisions == nil {
		return installStatement{}, os.ErrInvalid
	}
	// The signer emits one canonical document. Reject extra or repeated
	// fields, case variants, trailing input and lossy string conversions.
	canonical, err := json.Marshal(doc)
	if err != nil || !bytes.Equal(canonical, env.Payload) {
		return installStatement{}, os.ErrInvalid
	}
	for _, decision := range doc.Decisions {
		if !decision.Valid() {
			return installStatement{}, os.ErrInvalid
		}
	}
	return doc, nil
}

// Serialize before reading either store. Even if notifications from two
// parallel installs arrive in reverse order, the last snapshot includes both.
func publishInstalls(r roots.Roots, host string, pins installPeers) error {
	key, ok := pins[host]
	if !ok {
		return nil
	}
	dir := r.Config + "/run"
	cfg, err := runconfig.Read(dir + "/config.json")
	enabled, settingErr := cfg.Setting("auto-export")
	if err != nil || settingErr != nil {
		return os.ErrInvalid
	}
	if enabled != "true" {
		return nil
	}
	seedFile := r.Data + "/run/install-identity"
	return jsonfile.WithRegularLock(seedFile, func() error {
		private, err := loadInstallIdentity(seedFile)
		if err != nil || !key.Equal(private.Public()) {
			return os.ErrInvalid
		}
		view := grantView(dir)
		if view == nil {
			return os.ErrInvalid
		}
		hostPins, err := exportSnapshot(dir + "/host-allow.json")
		if err != nil {
			return err
		}
		known, err := exportSnapshot(dir + "/install-known.json")
		if err != nil {
			return err
		}
		rows, err := runstore.InstallDecisions(hostPins, known, exportLaneEnabled(dir+"/config.json"), func(eco, name string) bool { return view.Match(eco, name).Lane == "none" })
		if err != nil {
			return err
		}
		path := installPath(r, host)
		generation := time.Now().UnixNano()
		if raw, err := readReportFile(path); err == nil {
			if prev, e := verifyInstall(raw, host, key); e == nil {
				if reflect.DeepEqual(prev.Decisions, rows) {
					return nil
				}
				if generation <= prev.Generation {
					return os.ErrInvalid
				}
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		payload, err := json.Marshal(installStatement{installSchema, host, generation, rows})
		if err != nil {
			return err
		}
		return jsonfile.WriteAtomic(path, installEnvelope{payload, ed25519.Sign(private, payload)})
	})
}

type installWatermark struct {
	Generation int64  `json:"generation"`
	Digest     string `json:"digest"`
}

// Only the currently present, verified statement may grant an allowance.
// The unsynced watermark prevents an older file reviving a withdrawal.
func currentInstalls(r roots.Roots, host string, key ed25519.PublicKey) (installStatement, error) {
	raw, err := readReportFile(installPath(r, host))
	if err != nil {
		return installStatement{}, err
	}
	doc, err := verifyInstall(raw, host, key)
	if err != nil {
		return installStatement{}, err
	}
	dir := r.Data + "/run/install-generations"
	if err := os.MkdirAll(dir, 0700); err != nil {
		return installStatement{}, err
	}
	path := dir + "/" + host + "." + hex.EncodeToString(key) + ".json"
	next := installWatermark{doc.Generation, fmt.Sprintf("%x", sha256.Sum256(raw))}
	err = jsonfile.WithRegularLock(path, func() error {
		old, err := readReportFile(path)
		if err == nil {
			var prior installWatermark
			if strictjson.ExactDocument(old) != nil || json.Unmarshal(old, &prior) != nil || prior.Generation <= 0 ||
				prior.Generation > next.Generation || (prior.Generation == next.Generation && prior != next) {
				return os.ErrInvalid
			}
			if prior == next {
				return nil
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		return jsonfile.WriteAtomic(path, next)
	})
	if err != nil {
		return installStatement{}, err
	}
	return doc, nil
}

func refreshInstalls(r roots.Roots, stderr io.Writer) bool {
	pins, err := readInstallPeers(r)
	if err == nil && len(pins) == 0 {
		return true
	}
	host, hostErr := shortHost()
	if err != nil || hostErr != nil || publishInstalls(r, host, pins) != nil {
		fmt.Fprintln(stderr, runWarning+"could not publish install decisions; check install peers, the local identity and the sync directory")
		return false
	}
	return true
}

// Creating a local identity never enrolls a peer. Emit only the public key.
// A concurrent creator wins atomically. Never replace a lost enrolled seed.
func installIdentity(r roots.Roots, out io.Writer) int {
	host, err := shortHost()
	pins, e := readInstallPeers(r)
	if err != nil || e != nil {
		return 3
	}
	path := r.Data + "/run/install-identity"
	if _, err := os.Lstat(path); os.IsNotExist(err) && pins[host] == nil {
		_, priv, e := ed25519.GenerateKey(nil)
		if e != nil || os.MkdirAll(r.Data+"/run", 0700) != nil || jsonfile.Seed(path, string(priv.Seed())) != nil {
			return 3
		}
	}
	key, err := loadInstallIdentity(path)
	if err != nil {
		return 3
	}
	pub := key.Public().(ed25519.PublicKey)
	if pins[host] != nil && !pins[host].Equal(pub) {
		return 3
	}
	if _, err := fmt.Fprintln(out, base64.StdEncoding.EncodeToString(pub)); err != nil {
		return 3
	}
	return 0
}

func loadInstallIdentity(path string) (ed25519.PrivateKey, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, os.ErrInvalid
	}
	seed, err := readReportFile(path)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, os.ErrInvalid
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func installSync(args []string, out, stderr io.Writer) int {
	if len(args) != 1 || (args[0] != "publish" && args[0] != "read" && args[0] != "identity") {
		return 2
	}
	r, err := loadRoots()
	if err != nil {
		return 3
	}
	if args[0] == "identity" {
		return installIdentity(r, out)
	}
	if args[0] == "publish" {
		if !refreshInstalls(r, stderr) {
			return 1
		}
		return writeToolFields(out, []string{installSchema, "publish"})
	}
	host, err := shortHost()
	if err != nil {
		return 3
	}
	return readInstalls(r, host, out, stderr)
}

// A peerInstall is one decision from the current statement of a peer.
type peerInstall struct {
	runstore.InstallDecision
	origin, signer string
	generation     int64
}

// peerInstalls gives what every other peer decided. A statement that is not
// valid or not current gives nothing, and stderr says so.
func peerInstalls(r roots.Roots, self string, stderr io.Writer) ([]peerInstall, error) {
	pins, err := readInstallPeers(r)
	if err != nil {
		return nil, err
	}
	view := grantView(r.Config + "/run")
	if view == nil {
		return nil, os.ErrInvalid
	}
	var all []peerInstall
	for _, host := range slices.Sorted(maps.Keys(pins)) {
		if host == self {
			continue
		}
		doc, err := currentInstalls(r, host, pins[host])
		if err != nil {
			if !os.IsNotExist(err) {
				fmt.Fprintf(stderr, "%signoring invalid or outdated install decisions from %s\n", runWarning, host)
			}
			continue
		}
		for _, row := range doc.Decisions {
			if view.Match(row.Ecosystem, row.Name).Lane == "none" {
				all = append(all, peerInstall{row, host, hex.EncodeToString(pins[host]), doc.Generation})
			}
		}
	}
	return all, nil
}

func readInstalls(r roots.Roots, self string, out, stderr io.Writer) int {
	decisions, err := peerInstalls(r, self, stderr)
	if err != nil {
		return 3
	}
	fields := []string{installSchema, "read"}
	for _, row := range decisions {
		kind := "install"
		if row.Closure {
			kind = "closure"
			if row.ClosureBlock {
				kind = "closure-block"
			} else if row.Wait {
				kind = "closure-wait"
			}
		}
		ids, _ := json.Marshal(append([]string{}, row.Advisories...))
		fields = append(fields, row.Ecosystem, row.Name, row.Version, row.origin, fmt.Sprint(row.generation), row.signer, kind, string(ids), row.Source)
	}
	return writeToolFields(out, fields)
}
