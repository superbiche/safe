package kev

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

const whole = `{"title":"x","count":2,"vulnerabilities":[{"cveID":"CVE-2024-0001"},{"cveID":"CVE-2024-12345"}]}`

func TestOnlyAWholeCatalogIsRead(t *testing.T) {
	catalog, err := Parse([]byte(whole))
	if err != nil || !catalog.Lists("GHSA-x", "cve-2024-0001") || catalog.Lists("CVE-2024-1234") {
		t.Fatalf("%v, %v", catalog, err)
	}
	for name, document := range map[string]string{
		"nothing": ``, "not an object": `[]`, "no entry": `{"count":0,"vulnerabilities":[]}`,
		"cut short":          strings.Replace(whole, `"count":2`, `"count":3`, 1),
		"an entry twice":     strings.Replace(whole, "12345", "0001", 1),
		"an entry of no CVE": strings.Replace(whole, "CVE-2024-12345", "GHSA-1", 1),
		"a line break in it": strings.Replace(whole, "12345", `12345\n`, 1),
		"a repeated member":  strings.Replace(whole, `"title":"x"`, `"count":2`, 1),
		"two documents":      whole + whole,
	} {
		if _, err := Parse([]byte(document)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

func TestACatalogIsUsedForSevenDays(t *testing.T) {
	store := Store{t.TempDir()}
	if _, why := store.Read(now); !strings.Contains(why, "never fetched") {
		t.Errorf("no catalog: %q", why)
	}
	if err := store.Save([]byte(whole), now); err != nil {
		t.Fatal(err)
	}
	for age, want := range map[time.Duration]string{
		0: "", 7 * 24 * time.Hour: "", 7*24*time.Hour + time.Second: "older than 7 days", -time.Minute: "", -time.Hour: "in the future",
	} {
		catalog, why := store.Read(now.Add(age))
		if (catalog != nil) != (want == "") || !strings.Contains(why, want) {
			t.Errorf("after %s: %v, %q", age, catalog != nil, why)
		}
	}
	os.WriteFile(store.file(), []byte(whole[:40]), 0o600) //nolint:errcheck
	if catalog, why := store.Read(now); catalog != nil || !strings.Contains(why, "unreadable") {
		t.Errorf("a torn catalog: %q", why)
	}
}

func TestRefreshAsksAtMostOnceAnHour(t *testing.T) {
	store, asked := Store{t.TempDir()}, 0
	failing := func() ([]byte, error) { asked++; return nil, errors.New("offline") }
	working := func() ([]byte, error) { asked++; return []byte(whole), nil }
	store.Refresh(now, failing)
	store.Refresh(now.Add(59*time.Minute), working)
	if asked != 1 {
		t.Fatalf("asked %d times in an hour", asked)
	}
	store.Refresh(now.Add(time.Hour), working)
	store.Refresh(now.Add(24*time.Hour), working)
	if catalog, _ := store.Read(now.Add(time.Hour)); asked != 2 || catalog == nil {
		t.Fatalf("asked %d times, catalog %v", asked, catalog)
	}
	store.Refresh(now.Add(26*time.Hour), func() ([]byte, error) { asked++; return []byte("<html>"), nil })
	if catalog, _ := store.Read(now.Add(26 * time.Hour)); asked != 3 || catalog == nil {
		t.Error("an answer that is not a catalog replaced the stored one")
	}
	Store{store.Dir + "/none"}.Refresh(now, func() ([]byte, error) { t.Error("asked for no store"); return nil, nil })
}
