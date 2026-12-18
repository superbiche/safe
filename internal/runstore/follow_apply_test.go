package runstore

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

const peerStatement = `{"schema":"safe-host-allow-export/2","host":"peer","exported_at":"2026-12-12T10:00:00Z","packages":{"pkg":{"version":"1.0.0","sha":"sha-ok"},"next":{"version":"1.0.0"}}}`

func signedFixture(t *testing.T) *Follower {
	return &Follower{Dir: t.TempDir(), Today: "2026-12-12", Report: io.Discard,
		Pinned: func(string) bool { return true },
		Public: func(string, string) bool { return true },
		Lookup: func(eco, name, v string) ([]byte, error) {
			if eco != "npm" {
				t.Fatal(eco)
			}
			return []byte(fmt.Sprintf(`{"name":%q,"version":%q,"dist":{"integrity":"sha-ok"}}`, name, v)), nil
		},
		Committed: func(id, old, origin, stamp string, count int) {},
	}
}
func TestSignedFollowRetry(t *testing.T) {
	f := signedFixture(t)
	var diag bytes.Buffer
	f.Report = &diag
	apply := func(want string) {
		t.Helper()
		got, err := f.Apply([]byte(peerStatement), "peer", "signer")
		if err != nil || got != want {
			t.Fatalf("%s %v %s", got, err, diag.String())
		}
	}
	f.Preview = true
	apply("applied")
	if files, err := os.ReadDir(f.Dir); err != nil || len(files) != 0 || !strings.Contains(diag.String(), "would-add pkg@1.0.0") {
		t.Fatal(err, files, diag.String())
	}
	f.Preview = false
	var calls, edits []string
	fetch := f.Lookup
	f.Lookup = func(eco, name, v string) ([]byte, error) {
		calls = append(calls, name)
		if len(calls) == 2 {
			return fetch(eco, "unrelated", v)
		}
		return fetch(eco, name, v)
	}
	f.Committed = func(id, old, origin, stamp string, count int) { edits = append(edits, id) }
	read := func(file string) string {
		t.Helper()
		raw, err := os.ReadFile(f.Dir + "/" + file + ".json")
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	apply("failed")
	if strings.Contains(read("host-allow"), "pkg") || !strings.Contains(read("follow-state"), `"granted":["npm:next@1.0.0"]`) {
		t.Fatal(read("follow-state"))
	}
	apply("applied")
	state := read("follow-state")
	if !strings.Contains(state, `"granted":["npm:next@1.0.0","npm:pkg@1.0.0"]`) {
		t.Fatal(state)
	}
	if err := os.WriteFile(f.Dir+"/host-allow.json", []byte(`{"packages":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	apply("current")
	if read("host-allow") != `{"packages":{}}` || read("follow-state") != state || strings.Join(calls, ",") != "next,pkg,pkg" || strings.Join(edits, ",") != "next@1.0.0,pkg@1.0.0" {
		t.Fatal(calls, edits)
	}
	for _, value := range []string{peerStatement + " ", strings.Replace(peerStatement, "12-12", "12-11", 1)} {
		if event, _ := f.Apply([]byte(value), "peer", "signer"); event != "failed" && event != "stale" {
			t.Fatal(event)
		}
	}
	if len(calls) != 3 || state != read("follow-state") {
		t.Fatal(calls)
	}
}

func TestSignedFollowRecheck(t *testing.T) {
	for _, tc := range []string{"private", "unpin", "policy", "raced", "peer", "newer", "lock", "wrong hash"} {
		t.Run(tc, func(t *testing.T) {
			f := signedFixture(t)
			store := f.Dir + "/host-allow.json"
			ledger := f.Dir + "/follow-state.json"
			const concurrent = `{"packages":{"pkg":{"version":"2.0.0"}}}`
			const later = `{"origins":{"peer":{"accepted":"2026-12-19T10:00:00Z","applied":[]}}}`
			if tc == "lock" {
				if err := os.Symlink("decoy", store+".lock"); err != nil {
					t.Fatal(err)
				}
			}
			calls, writes := 0, 0
			f.Public = func(eco, name string) bool { return tc != "private" && (tc != "policy" || calls == 0) }
			f.Pinned = func(string) bool { return tc != "unpin" || calls == 0 }
			f.Committed = func(id, old, origin, stamp string, count int) { writes++ }
			fetch := f.Lookup
			f.Lookup = func(eco, name, v string) ([]byte, error) {
				calls++
				var err error
				switch tc {
				case "raced":
					err = os.WriteFile(store, []byte(concurrent), 0600)
				case "peer":
					err = os.WriteFile(store, []byte(strings.Replace(concurrent, "pkg", "other", 1)), 0600)
				case "newer":
					err = os.WriteFile(ledger, []byte(later), 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
				doc, err := fetch(eco, name, v)
				if tc == "wrong hash" {
					doc = bytes.ReplaceAll(doc, []byte("sha-ok"), []byte("sha-bad"))
				}
				return doc, err
			}
			one := strings.Replace(peerStatement, `,"next":{"version":"1.0.0"}`, "", 1)
			event, err := f.Apply([]byte(one), "peer", "signer")
			data, _ := os.ReadFile(store)
			state, _ := os.ReadFile(ledger)
			if tc == "peer" {
				if err != nil || event != "applied" || writes != 1 || !bytes.Contains(data, []byte(`"other"`)) {
					t.Fatal(event, err, writes, string(data))
				}
				return
			}
			if writes != 0 || event != "failed" && event != "stale" || bytes.Contains(state, []byte("pkg@")) {
				t.Fatal(event, err, string(state), writes)
			}
			if tc == "private" && calls != 0 || tc == "newer" && string(state) != later || tc == "raced" && string(data) != concurrent || tc != "raced" && len(data) > 0 {
				t.Fatal(calls, string(data), string(state))
			}
		})
	}
}

func TestFollowLocalConflict(t *testing.T) {
	for _, row := range []string{"null", "false", `{"version":""}`, `{"version":"1.0.0","ecosystem":"python"}`} {
		t.Run(row, func(t *testing.T) {
			f := signedFixture(t)
			var diag bytes.Buffer
			f.Report = &diag
			file := f.Dir + "/host-allow.json"
			raw := []byte(`{"packages":{"pkg":` + row + `}}`)
			if err := os.WriteFile(file, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if row[0] != '{' {
				if _, _, err := decode(raw); err == nil {
					t.Fatal("ordinary writer accepted malformed row")
				}
			}
			lookup := f.Lookup
			f.Lookup = func(eco, name, v string) ([]byte, error) {
				if name != "next" {
					t.Fatal("unexpected lookup", name)
				}
				return lookup(eco, name, v)
			}
			event, err := f.Apply([]byte(peerStatement), "peer", "signer")
			if err != nil || event != "failed" || !strings.Contains(diag.String(), "CONFLICT pkg:") {
				t.Fatal(event, err, diag.String())
			}
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			_, rows, err := hostRows(data)
			if err != nil || string(rows.rows["pkg"]) != row || rows.rows["next"] == nil {
				t.Fatal(string(data), err)
			}
		})
	}
}

func TestFollowConcurrentRevocation(t *testing.T) {
	f := signedFixture(t)
	file := f.Dir + "/host-allow.json"
	write := func(data string) {
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"packages":{"pkg":{"version":"1.0.0"}}}`)
	fetch := f.Lookup
	calls := 0
	f.Lookup = func(eco, name, v string) ([]byte, error) {
		calls++
		if name != "next" {
			t.Fatal("unexpected lookup", name)
		}
		write(`{"packages":{}}`)
		return fetch(eco, name, v)
	}
	for _, want := range []string{"applied", "current"} {
		ev, err := f.Apply([]byte(peerStatement), "peer", "signer")
		if err != nil || ev != want || calls != 1 {
			t.Fatal(ev, err, calls)
		}
		data, err := os.ReadFile(file)
		if err != nil || bytes.Contains(data, []byte(`"pkg"`)) || !bytes.Contains(data, []byte(`"next"`)) {
			t.Fatal(err, string(data))
		}
	}
}
