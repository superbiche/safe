package privtrust

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/strictjson"
)

// A missing store is empty. A damaged one must not look like a withdrawal
// or be replaced by an edit based on an incomplete snapshot.
func managementSnapshot(file string, dst any) ([]byte, error) {
	if file == "" {
		return nil, nil
	}
	if _, err := os.Lstat(file); os.IsNotExist(err) {
		return nil, nil
	}
	raw, err := jsonfile.ReadRegular(file)
	if err != nil || !utf8.Valid(raw) || !json.Valid(raw) || strictjson.RejectRepeatedMembers(raw) != nil {
		return nil, fmt.Errorf("%w: check %s", ErrMalformed, file)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil {
		return nil, fmt.Errorf("%w: check %s", ErrMalformed, file)
	}
	return raw, nil
}

func localSnapshot(file string) (Policy, []byte, error) {
	var pol Policy
	raw, err := managementSnapshot(file, &pol)
	if err != nil {
		return pol, nil, err
	}
	if raw == nil {
		return Policy{Schema: PolicySchema, Registries: map[string]Registry{}}, nil, nil
	}
	if pol.Registries == nil {
		return pol, nil, ErrMalformed
	}
	pol, err = validatePolicy(file, pol)
	return pol, raw, err
}

func originSnapshot(file string) (FollowState, []byte, error) {
	var fs FollowState
	raw, err := managementSnapshot(file, &fs)
	if err != nil {
		return fs, nil, err
	}
	if raw == nil {
		return FollowState{Origins: map[string]FollowedOrigin{}}, nil, nil
	}
	if fs.Origins == nil {
		return fs, nil, ErrMalformed
	}
	fs, err = validateOrigins(file, fs)
	return fs, raw, err
}

// ManagementView uses the runner's exact signer settings. Never hide a
// potential conflict when the ledger or signer configuration is unreadable.
func ManagementView(s Stores) (*View, error) {
	pol, _, err := localSnapshot(s.Policy)
	if err != nil {
		return nil, err
	}
	fs, _, err := originSnapshot(s.FollowState)
	if err != nil {
		return nil, err
	}
	var signers []string
	if s.Config != "" {
		cfg, err := runconfig.Read(s.Config)
		if err != nil {
			return nil, ErrInvalidSigners
		}
		signers, err = cfg.FollowSigners()
		if err != nil {
			return nil, ErrInvalidSigners
		}
	}
	// Build omits invalid rows for matching. A management report or overlap
	// check must not mistake an unreadable followed row for an absent one.
	for _, origin := range fs.Origins {
		if !slices.Contains(signers, strings.ToUpper(origin.Signer)) {
			continue
		}
		for id, reg := range origin.Registries {
			if _, err := ValidateRegistry(id, reg); err != nil {
				return nil, ErrMalformed
			}
		}
	}
	return Build(pol, fs, signers), nil
}

// AddRegistry validates and records a local registry. An existing id is
// refused (remove it first); a namespace overlapping another local or
// effective followed registry with a different origin is refused.
func AddRegistry(s Stores, id string, r Registry) (Registry, error) {
	r, err := ValidateRegistry(id, r)
	if err != nil {
		return r, err
	}
	dir, _ := filepath.Split(s.Policy)
	if dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return r, err
		}
	}
	err = jsonfile.WithRegularLock(s.Policy, func() error {
		pol, prior, err := localSnapshot(s.Policy)
		if err != nil {
			return err
		}
		if _, ok := pol.Registries[id]; ok {
			return fmt.Errorf("registry %s already exists; remove it first to change it", id)
		}
		pol.Registries[id] = r
		if err := checkPolicyOverlap(pol.Registries); err != nil {
			return err
		}
		v, err := ManagementView(Stores{FollowState: s.FollowState, Config: s.Config})
		if err != nil {
			return err
		}
		for _, ns := range r.Namespace {
			for _, fr := range v.registries {
				if fr.Ecosystem != r.Ecosystem || fr.Origin == r.Origin {
					continue
				}
				for _, fns := range fr.Namespace {
					if NamespacesOverlap(r.Ecosystem, ns, fns) {
						return fmt.Errorf("namespace %s overlaps %s followed from %s with a different origin (%s)", ns, fns, fr.Source.Host, fr.Origin)
					}
				}
			}
		}
		return jsonfile.ReplaceValue(s.Policy, prior, pol)
	})
	return r, err
}

// RemoveRegistry drops a local registry.
func RemoveRegistry(s Stores, id string) error {
	return jsonfile.WithRegularLock(s.Policy, func() error {
		pol, prior, err := localSnapshot(s.Policy)
		if err != nil {
			return err
		}
		if _, ok := pol.Registries[id]; !ok {
			return fmt.Errorf("no local registry %s", id)
		}
		delete(pol.Registries, id)
		return jsonfile.ReplaceValue(s.Policy, prior, pol)
	})
}

// ---------------------------------------------------------------------------
// Fleet statements
// ---------------------------------------------------------------------------

// Export builds the statement of this host's own registries.
func Export(s Stores, host, exportedAt string) (Statement, error) {
	if !ValidHost(host) {
		return Statement{}, fmt.Errorf("invalid short hostname")
	}
	if _, err := time.Parse(time.RFC3339, exportedAt); err != nil {
		return Statement{}, fmt.Errorf("exported_at must be an RFC 3339 instant")
	}
	st := Statement{Schema: StatementSchema, Host: host, ExportedAt: exportedAt,
		Registries: map[string]Registry{}}
	pol, _, err := localSnapshot(s.Policy)
	if err != nil {
		return Statement{}, err
	}
	st.Registries = pol.Registries
	return st, nil
}

// StatementResult reports a follow application.
type StatementResult struct {
	Result     string   `json:"result"` // applied | current | older | collision
	Host       string   `json:"host"`
	Generation string   `json:"generation"`
	Registries []string `json:"registries"`
	Warnings   []string `json:"warnings,omitempty"`
}

// ParseStatement validates a signed statement's bytes as untrusted input:
// envelope fields must be exact; each registry is re-validated as if typed
// locally, and invalid ones are dropped with a warning. Overlapping
// namespaces inside one statement drop the whole statement.
func ParseStatement(raw []byte, host string) (Statement, []string, error) {
	var st Statement
	if err := strictjson.RejectRepeatedMembers(raw); err != nil {
		return st, nil, fmt.Errorf("statement: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return st, nil, fmt.Errorf("statement is not a valid document: %v", err)
	}
	if st.Schema != StatementSchema {
		return st, nil, fmt.Errorf("statement schema must be %s", StatementSchema)
	}
	if st.Host != host || !ValidHost(host) {
		return st, nil, fmt.Errorf("statement host %q does not match its file name", st.Host)
	}
	if _, err := time.Parse(time.RFC3339, st.ExportedAt); err != nil {
		return st, nil, fmt.Errorf("statement exported_at is not an RFC 3339 instant")
	}
	var warns []string
	regs := map[string]Registry{}
	for _, id := range sortedKeys(st.Registries) {
		r, err := ValidateRegistry(id, st.Registries[id])
		if err != nil {
			warns = append(warns, "skipped registry: "+err.Error())
			continue
		}
		regs[id] = r
	}
	if err := checkPolicyOverlap(regs); err != nil {
		return st, warns, fmt.Errorf("statement: %v", err)
	}
	st.Registries = regs
	return st, warns, nil
}

// ApplyStatement records a verified statement in the follow ledger. A newer
// generation REPLACES the origin's previous statement (so an origin's
// removals propagate); an older one is refused; an equal
// generation with different bytes is a collision and changes nothing.
func ApplyStatement(stateFile, host, signer string, raw []byte, dryRun bool) (StatementResult, error) {
	return ApplyPinnedStatement(stateFile, host, signer, raw, dryRun, nil)
}

// ApplyPinnedStatement rechecks the verified primary after waiting for the
// ledger lock. The legacy file protocol performs its own signer check.
func ApplyPinnedStatement(stateFile, host, signer string, raw []byte, dryRun bool, pinned func(string) bool) (StatementResult, error) {
	res := StatementResult{Host: host}
	st, warns, err := ParseStatement(raw, host)
	res.Warnings = warns
	if err != nil {
		return res, err
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	gen, _ := time.Parse(time.RFC3339, st.ExportedAt)
	res.Generation = st.ExportedAt
	res.Registries = sortedKeys(st.Registries)
	apply := func() error {
		fs, err := LoadFollowState(stateFile)
		if err != nil {
			return err
		}
		if pinned != nil && !pinned(signer) {
			res.Result = "unpinned"
			return fmt.Errorf("signer no longer pinned")
		}
		if old, ok := fs.Origins[host]; ok {
			prev, perr := time.Parse(time.RFC3339, old.Accepted)
			if perr != nil {
				return fmt.Errorf("%w: follow ledger generation for %s", ErrMalformed, host)
			}
			switch {
			case gen.Before(prev):
				res.Result = "older"
				return nil
			case gen.Equal(prev) && old.StatementSHA256 != digest:
				res.Result = "collision"
				return nil
			case gen.Equal(prev) && old.Signer == signer:
				res.Result = "current"
				return nil
			}
		}
		res.Result = "applied"
		if dryRun {
			return nil
		}
		fs.Origins[host] = FollowedOrigin{Accepted: st.ExportedAt, StatementSHA256: digest,
			Signer: signer, Registries: st.Registries}
		return jsonfile.WriteAtomic(stateFile, fs)
	}
	if dryRun {
		return res, apply()
	}
	return res, jsonfile.WithLock(stateFile, apply)
}

// ForgetOrigin drops one origin from the follow ledger.
func ForgetOrigin(stateFile, host string) (bool, error) {
	found := false
	err := jsonfile.WithRegularLock(stateFile, func() error {
		fs, prior, err := originSnapshot(stateFile)
		if err != nil {
			return err
		}
		if _, ok := fs.Origins[host]; !ok {
			return nil
		}
		found = true
		delete(fs.Origins, host)
		return jsonfile.ReplaceValue(stateFile, prior, fs)
	})
	return found, err
}

// ListEntry is one row of the effective registry listing.
type ListEntry struct {
	ID        string   `json:"id"`
	Ecosystem string   `json:"ecosystem"`
	Origin    string   `json:"origin"`
	Namespace []string `json:"namespace"`
	Source    Source   `json:"source"`
}

// Listing is the effective state for list/doctor.
type Listing struct {
	Registries []ListEntry `json:"registries"`
	Conflicts  []string    `json:"conflicts"`
}

// List reports the effective registries and any cross-source conflicts.
func (v *View) List() Listing {
	l := Listing{Registries: []ListEntry{}, Conflicts: []string{}}
	for _, r := range v.registries {
		l.Registries = append(l.Registries, ListEntry{ID: r.Source.RegistryID, Ecosystem: r.Ecosystem,
			Origin: r.Origin, Namespace: r.Namespace, Source: r.Source})
	}
	for i, a := range v.registries {
		for _, b := range v.registries[i+1:] {
			if a.Ecosystem != b.Ecosystem || a.Origin == b.Origin {
				continue
			}
			for _, na := range a.Namespace {
				for _, nb := range b.Namespace {
					if NamespacesOverlap(a.Ecosystem, na, nb) {
						l.Conflicts = append(l.Conflicts, fmt.Sprintf("%s namespace %s (%s via %s) overlaps %s (%s via %s)",
							a.Ecosystem, na, a.Origin, srcLabel(a.Source), nb, b.Origin, srcLabel(b.Source)))
					}
				}
			}
		}
	}
	return l
}

func srcLabel(s Source) string {
	if s.Kind == KindLocal {
		return "local " + s.RegistryID
	}
	return "followed " + s.Host + " " + s.RegistryID
}
