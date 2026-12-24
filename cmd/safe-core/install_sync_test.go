package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/roots"
)

func installFixture(t *testing.T, shared string, pins installPeers, host string) roots.Roots {
	t.Helper()
	r := roots.Roots{Home: shared, Config: t.TempDir(), Data: t.TempDir()}
	for _, dir := range []string{r.Home + "/Sync/state/safe", r.Data + "/run", r.Config + "/run"} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pins[host] = pub
	if err := os.WriteFile(r.Data+"/run/install-identity", key.Seed(), 0600); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestInstallSync(t *testing.T) {
	shared := t.TempDir()
	pins := installPeers{}
	machines := map[string]roots.Roots{}
	for _, origin := range []string{"first", "second", "third"} {
		machines[origin] = installFixture(t, shared, pins, origin)
	}
	write := func(file, body string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for origin, r := range machines {
		if err := jsonfile.WriteAtomic(r.Config+"/run/install-peers.json", pins); err != nil {
			t.Fatal(err)
		}
		// The receipt arrives after the last host edit. No new pin or
		// operator terminal follows it.
		write(r.Config+"/run/host-allow.json", `{"packages":{"pin":{"version":"1.0.0","ecosystem":"npm","sha":"abc"}}}`)
		if err := publishInstalls(r, origin, pins); err != nil {
			t.Fatal(err)
		}
		write(r.Config+"/run/install-known.json", fmt.Sprintf(`{"packages":{
			"npm:%s":{"version":"52.0.0","source":"implicit-default","verdict":"GO"},
			"npm:from-peer":{"version":"1","source":"implicit-default","verdict":"ALLOWED_VIA_FOLLOWED_INSTALL"}
		},"approvals":{"npm:dep":[{"version":"1.0.0","source":"implicit-default","scope":"closure",
			"decision":"BLOCK_TTY_OVERRIDE","advisories":["GHSA-1"]}]}}`, origin))
		if err := publishInstalls(r, origin, pins); err != nil {
			t.Fatal(err)
		}
	}
	read := func(host string) string {
		t.Helper()
		rows, err := peerInstalls(machines[host], host, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		for _, row := range rows {
			fmt.Fprintf(&out, "%s %s %s from %s closure=%v block=%v\n", row.Ecosystem, row.Name, row.Version, row.origin, row.Closure, row.ClosureBlock)
		}
		return out.String()
	}
	for host := range machines {
		got := read(host)
		for origin := range machines {
			want := "npm " + origin + " 52.0.0 from " + origin + " "
			if strings.Contains(got, want) != (host != origin) {
				t.Fatal(host, origin, got)
			}
		}
		if strings.Count(got, "npm dep ") != 2 || strings.Count(got, "closure=true block=true") != 2 {
			t.Fatal("unnamed dependency gained a named install", got)
		}
		if strings.Contains(got, "from-peer") || strings.Count(got, " pin ") != 2 {
			t.Fatal(got)
		}
	}
	r := machines["first"]
	file := installPath(r, "first")
	initial, err := readReportFile(file)
	if err != nil {
		t.Fatal(err)
	}
	write(r.Config+"/run/install-known.json", `{"packages":{}}`)
	if err := publishInstalls(r, "first", pins); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read("second"), " first 52.") {
		t.Fatal("withdrawal missed")
	}
	write(file, string(initial))
	if strings.Contains(read("second"), " first 52.") {
		t.Fatal("rollback accepted")
	}
	var env installEnvelope
	if json.Unmarshal(initial, &env) != nil {
		t.Fatal("bad fixture")
	}
	env.Payload = bytes.ReplaceAll(env.Payload, []byte("52.0.0"), []byte("53.0.0"))
	if err := jsonfile.WriteAtomic(file, env); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read("third"), " first ") {
		t.Fatal("tamper accepted")
	}
	if _, err := verifyInstall(initial, "second", pins["first"]); err == nil {
		t.Fatal("wrong origin")
	}
	if _, err := verifyInstall(initial, "first", pins["second"]); err == nil {
		t.Fatal("wrong key")
	}
	write(file, string(initial))
	write(machines["third"].Config+"/run/install-peers.json", "{}")
	if got := read("third"); got != "" {
		t.Fatal("unpin", got)
	}
	write(r.Config+"/run/config.json", `{"follow":{"auto_export":false}}`)
	if err := publishInstalls(r, "first", pins); err != nil {
		t.Fatal(err)
	}
	if got, err := readReportFile(file); err != nil || !bytes.Equal(got, initial) {
		t.Fatal("opt out")
	}
}

func TestInstallSyncEntry(t *testing.T) {
	host, err := shortHost()
	if err != nil {
		t.Fatal(err)
	}
	pins := installPeers{}
	r := installFixture(t, t.TempDir(), pins, host)
	prev := loadRoots
	t.Cleanup(func() { loadRoots = prev })
	loadRoots = func() (roots.Roots, error) { return r, nil }
	check := func(verb string, code int) {
		t.Helper()
		var out, diag bytes.Buffer
		in := strings.NewReader("caller")
		if rc := run([]string{"install-sync", verb}, in, &out, &diag); rc != code || in.Len() != 6 {
			t.Fatal(rc, diag.String())
		}
		if code == 0 && out.String() != installSchema+"\x00"+verb+"\x00end\x00" || code != 0 && out.Len() != 0 {
			t.Fatal(out.String())
		}
	}
	check("publish", 0)
	if _, err := os.Stat(installPath(r, host)); !os.IsNotExist(err) {
		t.Fatal("unsolicited publication")
	}
	conf := r.Config + "/run/install-peers.json"
	if err := jsonfile.WriteAtomic(conf, pins); err != nil {
		t.Fatal(err)
	}
	check("publish", 0)
	if _, err := os.Stat(installPath(r, host)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(r.Data+"/run/install-identity", 0644); err != nil {
		t.Fatal(err)
	}
	check("publish", 1)
	pins["other"] = pins[host]
	if err := jsonfile.WriteAtomic(conf, pins); err != nil {
		t.Fatal(err)
	}
	if _, err := peerInstalls(r, host, io.Discard); err == nil {
		t.Fatal("one key for two machines was accepted")
	}
	check("read", 2)
	check("publish", 1)
	check("enroll", 2)
}

func TestInstallIdentity(t *testing.T) {
	useRoots(t, t.TempDir())
	r, _ := loadRoots()
	var one, two bytes.Buffer
	if installIdentity(r, &one) != 0 || installIdentity(r, &two) != 0 || one.String() != two.String() {
		t.Fatal("unstable identity")
	}
	key, err := loadInstallIdentity(r.Data + "/run/install-identity")
	if err != nil || one.String() != base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))+"\n" {
		t.Fatal("wrong public key")
	}
	if err := os.MkdirAll(r.Config+"/run", 0700); err != nil {
		t.Fatal(err)
	}
	host, _ := shortHost()
	if err := jsonfile.WriteAtomic(r.Config+"/run/install-peers.json", installPeers{host: key.Public().(ed25519.PublicKey)}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(r.Data + "/run/install-identity"); err != nil {
		t.Fatal(err)
	}
	if installIdentity(r, io.Discard) != 3 {
		t.Fatal("replaced lost seed")
	}
}
