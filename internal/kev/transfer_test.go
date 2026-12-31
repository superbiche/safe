package kev

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPublicTransferExcludesUnrelatedDataAndPreservesMembership(t *testing.T) {
	fetchedAt := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	fetchedLine := []byte(strconv.FormatInt(fetchedAt.Unix(), 10) + "\n")
	checkNow := fetchedAt.Add(3*24*time.Hour + 5*time.Minute + 789*time.Nanosecond)

	rich := []byte(`{
		"title": "CISA Catalog of Known Exploited Vulnerabilities",
		"catalogVersion": "2026.12.24",
		"dateReleased": "2026-12-24T11:00:00.0000Z",
		"sourcePath": "/home/workstation/.local/share/safe/audit/ioc/catalogs/cisa-kev.json",
		"credentials": "Bearer secret-workstation-token",
		"count": 3,
		"vulnerabilities": [
			{
				"cveID": "CVE-2024-2000",
				"vendorProject": "ExampleCorp",
				"product": "Widget",
				"vulnerabilityName": "Untrusted <script>alert(1)</script> string",
				"dateAdded": "2024-02-01",
				"shortDescription": "Arbitrary metadata that must not leave the workstation",
				"requiredAction": "Apply updates",
				"dueDate": "2024-02-22",
				"knownRansomwareCampaignUse": "Known",
				"cwes": ["CWE-78"],
				"notes": "https://internal.example.invalid/private-note"
			},
			{
				"cveID": "CVE-2023-99999",
				"vendorProject": "OtherCorp",
				"notes": "secret-note-2"
			},
			{
				"cveID": "CVE-2024-10000",
				"extra": {"nested": "should-be-dropped"}
			}
		]
	}`)

	orig, err := Parse(rich)
	if err != nil {
		t.Fatalf("Parse(rich): %v", err)
	}

	gotCatalog, gotFetchedAt, ok := PublicTransfer(rich, fetchedLine, checkNow)
	if !ok {
		t.Fatal("PublicTransfer returned ok=false for valid rich catalog")
	}

	const wantJSON = `{"count":3,"vulnerabilities":[{"cveID":"CVE-2023-99999"},{"cveID":"CVE-2024-10000"},{"cveID":"CVE-2024-2000"}]}`
	if string(gotCatalog) != wantJSON {
		t.Fatalf("catalog bytes mismatch:\n got: %s\nwant: %s", gotCatalog, wantJSON)
	}

	for _, forbidden := range []string{
		"title", "catalogVersion", "dateReleased", "sourcePath", "credentials",
		"workstation", "Bearer", "secret", "vendorProject", "ExampleCorp",
		"Widget", "script", "shortDescription", "requiredAction", "dueDate",
		"knownRansomwareCampaignUse", "cwes", "notes", "internal.example.invalid",
		"extra", "nested", "should-be-dropped",
	} {
		if bytes.Contains(gotCatalog, []byte(forbidden)) {
			t.Errorf("minimal catalog leaked unrelated string %q: %s", forbidden, gotCatalog)
		}
	}

	// Verify schema strictly: only count and vulnerabilities, and only cveID per entry.
	var top map[string]json.RawMessage
	if err := json.Unmarshal(gotCatalog, &top); err != nil {
		t.Fatalf("unmarshal minimal catalog: %v", err)
	}
	if len(top) != 2 || top["count"] == nil || top["vulnerabilities"] == nil {
		t.Fatalf("unexpected top-level fields: %v", top)
	}
	var entries []map[string]json.RawMessage
	if err := json.Unmarshal(top["vulnerabilities"], &entries); err != nil {
		t.Fatalf("unmarshal vulnerabilities: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("got %d entries, want 3", len(entries))
	}
	for i, entry := range entries {
		if len(entry) != 1 || entry["cveID"] == nil {
			t.Errorf("entry %d has unexpected fields: %v", i, entry)
		}
	}

	// Round-trip through kev.Parse and verify identical CVE set and digest.
	roundTrip, err := Parse(gotCatalog)
	if err != nil {
		t.Fatalf("Parse(gotCatalog): %v", err)
	}
	if roundTrip.Digest() != orig.Digest() {
		t.Errorf("digest mismatch: got %q, want %q", roundTrip.Digest(), orig.Digest())
	}
	if !maps.Equal(roundTrip.cves, orig.cves) {
		t.Errorf("CVE set mismatch: got %v, want %v", roundTrip.cves, orig.cves)
	}
	for _, id := range []string{"CVE-2023-99999", "cve-2024-10000", "CVE-2024-2000"} {
		if !roundTrip.Lists(id) {
			t.Errorf("round-tripped catalog missing %q", id)
		}
	}
	if roundTrip.Lists("CVE-2024-0001") {
		t.Error("round-tripped catalog unexpectedly listed absent CVE")
	}

	// Original timestamp must be preserved without renewal to checkNow.
	if !gotFetchedAt.Equal(fetchedAt) || gotFetchedAt.Location() != time.UTC {
		t.Errorf("fetchedAt = %v (%v), want %v (UTC)", gotFetchedAt, gotFetchedAt.Location(), fetchedAt)
	}
	if !bytes.Equal(seconds(gotFetchedAt), fetchedLine) {
		t.Errorf("seconds(fetchedAt) = %q, want %q", seconds(gotFetchedAt), fetchedLine)
	}
	if gotFetchedAt.Equal(checkNow) {
		t.Error("fetchedAt was renewed to now")
	}
}

func TestPublicTransferStableOrderingAndCompleteMembership(t *testing.T) {
	fetchedAt := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	fetchedLine := []byte(strconv.FormatInt(fetchedAt.Unix(), 10) + "\n")

	wantIDs := make([]string, 0, 24)
	for year := 2021; year <= 2024; year++ {
		for _, num := range []string{"0001", "0010", "10000", "2000", "9999", "100000"} {
			wantIDs = append(wantIDs, fmt.Sprintf("CVE-%d-%s", year, num))
		}
	}

	buildRaw := func(order []string, extraField string) []byte {
		var b strings.Builder
		b.WriteString(`{"title":`)
		b.WriteString(strconv.Quote(extraField))
		b.WriteString(`,"count":`)
		b.WriteString(strconv.Itoa(len(order)))
		b.WriteString(`,"vulnerabilities":[`)
		for i, id := range order {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `{"cveID":%q,"note":%q}`, id, fmt.Sprintf("meta-%d-%s", i, extraField))
		}
		b.WriteString(`]}`)
		return []byte(b.String())
	}

	reversed := make([]string, len(wantIDs))
	for i := range wantIDs {
		reversed[len(wantIDs)-1-i] = wantIDs[i]
	}
	interleaved := make([]string, 0, len(wantIDs))
	for i := 0; i < len(wantIDs)/2; i++ {
		interleaved = append(interleaved, wantIDs[len(wantIDs)-1-i], wantIDs[i])
	}

	first, firstAt, ok := PublicTransfer(buildRaw(wantIDs, "alpha"), fetchedLine, fetchedAt)
	if !ok {
		t.Fatal("PublicTransfer failed on baseline catalog")
	}

	for name, raw := range map[string][]byte{
		"reversed":    buildRaw(reversed, "beta"),
		"interleaved": buildRaw(interleaved, "gamma"),
		"repeated":    buildRaw(wantIDs, "delta"),
	} {
		got, gotAt, ok := PublicTransfer(raw, fetchedLine, fetchedAt.Add(time.Hour))
		if !ok {
			t.Fatalf("%s: PublicTransfer returned ok=false", name)
		}
		if !bytes.Equal(got, first) {
			t.Errorf("%s: output bytes differ from baseline", name)
		}
		if !gotAt.Equal(firstAt) {
			t.Errorf("%s: fetchedAt = %v, want %v", name, gotAt, firstAt)
		}
	}

	parsed, err := Parse(first)
	if err != nil {
		t.Fatalf("Parse(first): %v", err)
	}
	if len(parsed.cves) != len(wantIDs) {
		t.Fatalf("parsed %d CVEs, want %d", len(parsed.cves), len(wantIDs))
	}
	for _, id := range wantIDs {
		if !parsed.Lists(id) {
			t.Errorf("missing expected CVE %q", id)
		}
	}

	// Verify strictly ascending lexical order of emitted cveIDs.
	var decoded transferCatalog
	if err := json.Unmarshal(first, &decoded); err != nil {
		t.Fatalf("unmarshal decoded: %v", err)
	}
	if decoded.Count != len(wantIDs) || len(decoded.Vulnerabilities) != len(wantIDs) {
		t.Fatalf("decoded count=%d len=%d, want %d", decoded.Count, len(decoded.Vulnerabilities), len(wantIDs))
	}
	for i := 1; i < len(decoded.Vulnerabilities); i++ {
		if !(decoded.Vulnerabilities[i-1].CVEID < decoded.Vulnerabilities[i].CVEID) {
			t.Errorf("entries not strictly sorted at %d: %q then %q",
				i, decoded.Vulnerabilities[i-1].CVEID, decoded.Vulnerabilities[i].CVEID)
		}
	}
}

func TestPublicTransferTimestampBoundariesAndTimezone(t *testing.T) {
	fetchedAt := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	fetchedLine := []byte(strconv.FormatInt(fetchedAt.Unix(), 10) + "\n")
	paris := time.FixedZone("CET", 3600)

	accepted := []struct {
		name string
		now  time.Time
	}{
		{"exact fetch time", fetchedAt},
		{"non-UTC now at same instant", fetchedAt.In(paris)},
		{"mid-window", fetchedAt.Add(3 * 24 * time.Hour)},
		{"exact maxAge boundary", fetchedAt.Add(maxAge)},
	}
	for _, tc := range accepted {
		catalog, gotAt, ok := PublicTransfer([]byte(whole), fetchedLine, tc.now)
		if !ok || catalog == nil {
			t.Errorf("%s: got ok=%v catalog=%v, want ok=true", tc.name, ok, catalog)
			continue
		}
		if !gotAt.Equal(fetchedAt) || gotAt.Location() != time.UTC {
			t.Errorf("%s: got fetchedAt=%v (%v), want %v (UTC)", tc.name, gotAt, gotAt.Location(), fetchedAt)
		}
	}

	// Canonical zero timestamp is valid when now is within maxAge of the epoch,
	// and rejected as stale at modern timestamps.
	if catalog, gotAt, ok := PublicTransfer([]byte(whole), []byte("0\n"), time.Unix(60, 0).UTC()); !ok || catalog == nil || !gotAt.Equal(time.Unix(0, 0).UTC()) {
		t.Errorf("epoch zero within maxAge: got (%v, %v, %v), want valid epoch", catalog != nil, gotAt, ok)
	}
	if catalog, gotAt, ok := PublicTransfer([]byte(whole), []byte("0\n"), fetchedAt); ok || catalog != nil || !gotAt.IsZero() {
		t.Errorf("epoch zero stale: got (%v, %v, %v), want rejected", catalog != nil, gotAt, ok)
	}

	rejected := []struct {
		name string
		now  time.Time
	}{
		{"1ns in future", fetchedAt.Add(-time.Nanosecond)},
		{"1s in future", fetchedAt.Add(-time.Second)},
		{"1m in future (no Store clock-skew grace)", fetchedAt.Add(-time.Minute)},
		{"1h in future", fetchedAt.Add(-time.Hour)},
		{"1ns past maxAge", fetchedAt.Add(maxAge + time.Nanosecond)},
		{"1s past maxAge", fetchedAt.Add(maxAge + time.Second)},
		{"far past maxAge", fetchedAt.Add(365 * 24 * time.Hour)},
		{"zero now", time.Time{}},
	}
	for _, tc := range rejected {
		catalog, gotAt, ok := PublicTransfer([]byte(whole), fetchedLine, tc.now)
		if ok || catalog != nil || !gotAt.IsZero() {
			t.Errorf("%s: got (catalog=%q, fetchedAt=%v, ok=%v), want (nil, zero, false)", tc.name, catalog, gotAt, ok)
		}
	}
}

func TestPublicTransferRejectsPartialOrAmbiguousData(t *testing.T) {
	fetchedAt := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	validFetched := []byte(strconv.FormatInt(fetchedAt.Unix(), 10) + "\n")
	sec := strconv.FormatInt(fetchedAt.Unix(), 10)

	badFetched := map[string][]byte{
		"nil":                    nil,
		"empty":                  []byte(""),
		"newline only":           []byte("\n"),
		"missing newline":        []byte(sec),
		"crlf":                   []byte(sec + "\r\n"),
		"extra trailing newline": []byte(sec + "\n\n"),
		"two timestamp lines":    []byte(sec + "\n" + sec + "\n"),
		"trailing garbage line":  []byte(sec + "\nextra\n"),
		"leading space":          []byte(" " + sec + "\n"),
		"trailing space":         []byte(sec + " \n"),
		"leading tab":            []byte("\t" + sec + "\n"),
		"leading zero":           []byte("0" + sec + "\n"),
		"double zero":            []byte("00\n"),
		"plus sign":              []byte("+" + sec + "\n"),
		"minus sign":             []byte("-" + sec + "\n"),
		"plus zero":              []byte("+0\n"),
		"minus zero":             []byte("-0\n"),
		"fractional seconds":     []byte(sec + ".0\n"),
		"underscore separator":   []byte("1_798_113_600\n"),
		"trailing letters":       []byte(sec + "s\n"),
		"embedded nul":           []byte(sec + "\x00\n"),
		"non-ascii digits":       []byte("١٧٩٨١١٣٦٠٠\n"),
		"over twelve digits":     []byte("1000000000000\n"),
		"int64 overflow":         []byte("99999999999999999999\n"),
	}
	for name, fetched := range badFetched {
		catalog, gotAt, ok := PublicTransfer([]byte(whole), fetched, fetchedAt)
		if ok || catalog != nil || !gotAt.IsZero() {
			t.Errorf("bad fetched %q (%q): got (catalog=%q, fetchedAt=%v, ok=%v), want (nil, zero, false)",
				name, fetched, catalog, gotAt, ok)
		}
	}

	badCatalog := map[string][]byte{
		"nil":                     nil,
		"empty":                   []byte(""),
		"not an object":           []byte("[]"),
		"empty object":            []byte("{}"),
		"truncated json":          []byte(whole[:40]),
		"zero entries":            []byte(`{"count":0,"vulnerabilities":[]}`),
		"missing count":           []byte(`{"vulnerabilities":[{"cveID":"CVE-2024-0001"}]}`),
		"missing vulnerabilities": []byte(`{"count":1}`),
		"null count":              []byte(`{"count":null,"vulnerabilities":[{"cveID":"CVE-2024-0001"}]}`),
		"string count":            []byte(`{"count":"2","vulnerabilities":[{"cveID":"CVE-2024-0001"},{"cveID":"CVE-2024-12345"}]}`),
		"float count":             []byte(`{"count":2.5,"vulnerabilities":[{"cveID":"CVE-2024-0001"},{"cveID":"CVE-2024-12345"}]}`),
		"count larger than list":  []byte(strings.Replace(whole, `"count":2`, `"count":3`, 1)),
		"count smaller than list": []byte(strings.Replace(whole, `"count":2`, `"count":1`, 1)),
		"duplicate cve":           []byte(strings.Replace(whole, "12345", "0001", 1)),
		"non-cve id":              []byte(strings.Replace(whole, "CVE-2024-12345", "GHSA-1234-5678-9012", 1)),
		"lowercase cve id":        []byte(strings.Replace(whole, "CVE-2024-12345", "cve-2024-12345", 1)),
		"cve id with newline":     []byte(strings.Replace(whole, "12345", `12345\n`, 1)),
		"null vulnerability item": []byte(`{"count":1,"vulnerabilities":[null]}`),
		"repeated top-level key":  []byte(strings.Replace(whole, `"title":"x"`, `"count":2`, 1)),
		"repeated entry key":      []byte(`{"count":1,"vulnerabilities":[{"cveID":"CVE-2024-0001","cveID":"CVE-2024-0002"}]}`),
		"two json documents":      []byte(whole + whole),
		"trailing garbage":        []byte(whole + " trailing"),
	}
	for name, raw := range badCatalog {
		catalog, gotAt, ok := PublicTransfer(raw, validFetched, fetchedAt)
		if ok || catalog != nil || !gotAt.IsZero() {
			t.Errorf("bad catalog %q: got (catalog=%q, fetchedAt=%v, ok=%v), want (nil, zero, false)",
				name, catalog, gotAt, ok)
		}
	}
}
