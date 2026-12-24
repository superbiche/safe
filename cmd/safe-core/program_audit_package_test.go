package main

import (
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/jsonfile"
)

// What an audit records on one machine is what an audit reads on another.
func TestAuditsShareTheirInstallDecisions(t *testing.T) {
	self, err := shortHost()
	if err != nil {
		t.Skip(err)
	}
	shared, pins := t.TempDir(), installPeers{}
	mine, theirs := installFixture(t, shared, pins, self), installFixture(t, shared, pins, "elsewhere")
	errOut, err := os.CreateTemp(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer errOut.Close()
	said := func() string {
		raw, _ := os.ReadFile(errOut.Name())
		return string(raw)
	}
	const known = `{"packages":{"npm:left":{"version":"1.0.0","source":"implicit-default","verdict":"GO"}}}`
	h := &host.Host{Name: "safe-audit", Roots: mine, Stderr: errOut}
	peers := installPeersOf(h)
	if peers.Publish(); len(peers.Decisions()) != 0 || said() != "" {
		t.Errorf("a machine with no peers said %q", said())
	}
	if err := jsonfile.WriteAtomic(mine.Config+"/run/install-peers.json", pins); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(theirs.Config+"/run/install-known.json", []byte(known), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := publishInstalls(theirs, "elsewhere", pins); err != nil {
		t.Fatal(err)
	}
	decisions := peers.Decisions()
	if len(decisions) != 1 || decisions[0].Name != "left" || decisions[0].Version != "1.0.0" || decisions[0].Origin != "elsewhere" || decisions[0].Signer == "" {
		t.Errorf("read %+v, said %q", decisions, said())
	}
	if err := os.WriteFile(mine.Config+"/run/install-known.json", []byte(strings.Replace(known, "left", "right", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	peers.Publish()
	if raw, err := os.ReadFile(installPath(mine, self)); err != nil || len(raw) == 0 || said() != "" {
		t.Errorf("nothing was published: %v, said %q", err, said())
	}
	if err := os.Remove(mine.Data + "/run/install-identity"); err != nil {
		t.Fatal(err)
	}
	if peers.Publish(); !strings.Contains(said(), "sharing unconfirmed") {
		t.Errorf("a publication that failed said %q", said())
	}
}
