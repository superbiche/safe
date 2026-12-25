package treescan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/superbiche/safe/internal/auditmachine"
	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/grypedb"
	"github.com/superbiche/safe/internal/host"
)

// A match against an older database misses what was published since.
const grypeDatabaseAge = 7 * 24 * time.Hour

// databaseState is what a grype says of its vulnerability database.
type databaseState struct {
	Healthy bool   `json:"healthy"`
	Status  string `json:"status"`
	Detail  string `json:"detail"`
}

func grypeState(ctx context.Context, tools *audittool.Finder, cwd, grype string) databaseState {
	if grype == "" {
		return databaseState{Status: "unavailable", Detail: "grype unavailable"}
	}
	cmd := tools.Probed(ctx, grype, "db", "status", "-o", "json", "-q")
	cmd.Dir = cwd
	out, _, _ := output(cmd)
	var db *struct {
		Valid        bool
		Built, Error string
	}
	if json.Unmarshal(out, &db) != nil || db == nil {
		return databaseState{Status: "error", Detail: "grype db status failed"}
	}
	state := databaseState{Status: "ok", Healthy: true, Detail: "no usable db metadata"}
	if db.Built != "" {
		state.Detail = "built=" + audittool.Clean(db.Built)
	} else if db.Error != "" {
		state.Detail = audittool.Clean(db.Error)
	}
	built, err := time.Parse(time.RFC3339, db.Built)
	switch {
	case !db.Valid:
		state.Healthy, state.Status = false, "invalid"
	case err == nil && time.Since(built) > grypeDatabaseAge:
		state.Healthy, state.Status = false, "stale"
	}
	return state
}

func grypeUpdate(ctx context.Context, h *host.Host, tools *audittool.Finder, cwd, grype string) error {
	if grypedb.Clean(h.Roots.Home, time.Now()) != nil {
		audittool.Warnf(h, "could not clean old Grype downloads under the operator home")
	}
	cmd := tools.Probed(ctx, grype, "db", "update")
	cmd.Dir = cwd
	_, stderr, code := output(cmd)
	if code != 0 {
		return errors.New("grype db update failed: " + audittool.Clean(extract(stderr, 240)))
	}
	return nil
}

func (r *run) grypeHealthy(m auditmachine.Machine) bool {
	entry, err := r.recorded(m)
	if err != nil {
		return false
	}
	var state databaseState
	if m.Kind == "ssh" {
		o, err := r.remote(m)
		if err == nil {
			err = o.ask(order{Op: "grype-health", Grype: entry.Path("grype")}, &state)
		}
		if err != nil {
			state = databaseState{Status: "error", Detail: err.Error()}
		}
	} else {
		cwd, err := r.scratch("cwd.")
		if err != nil {
			state = databaseState{Status: "error", Detail: err.Error()}
		} else {
			state = grypeState(r.ctx, r.tools, cwd, r.tools.Resolve("grype"))
		}
	}
	if !state.Healthy {
		audittool.Warnf(r.h, "%s: grype db health check failed (%s, %s)", m.Name, state.Status, state.Detail)
	}
	return state.Healthy
}

// grypeDatabase leaves the machine with a database that can be used.
func (r *run) grypeDatabase(m auditmachine.Machine) error {
	if r.grypeHealthy(m) {
		return nil
	}
	audittool.Infof(r.h, "%s: updating Grype vulnerability database", m.Name)
	var err error
	if m.Kind == "ssh" {
		var entry auditmachine.Entry
		var o *remote
		if entry, err = r.recorded(m); err == nil {
			o, err = r.remote(m)
		}
		if err == nil {
			var done bool
			err = o.ask(order{Op: "grype-update", Grype: entry.Path("grype")}, &done)
		}
	} else {
		var cwd string
		if cwd, err = r.scratch("cwd."); err == nil {
			err = grypeUpdate(r.ctx, r.h, r.tools, cwd, r.tools.Resolve("grype"))
		}
	}
	if err != nil {
		return fmt.Errorf("%s: Grype DB update failed (%v)", m.Name, err)
	}
	if !r.grypeHealthy(m) {
		return fmt.Errorf("%s: Grype DB is still unusable after update", m.Name)
	}
	return nil
}
