package cvss

import (
	"cmp"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
)

// The fixture is the output of FIRST's own calculator
// (tests/audit/generate_cvss4_fixture.js).
func TestScore4KnownAnswers(t *testing.T) {
	raw, err := os.ReadFile("../../tests/audit/fixtures/cvss4-known-answers.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Vector string
		Score  float64
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 500 {
		t.Fatalf("%d known answers", len(cases))
	}
	for _, tc := range cases {
		if got, ok := Score4(tc.Vector); !ok || got != tc.Score {
			t.Errorf("%s => %v %v, want %v", tc.Vector, got, ok, tc.Score)
		}
	}
}

// tests/audit/cvss4_exhaustive.sh gives every base vector to FIRST's own
// calculator and runs this on its answers: vector, ten times the score, band.
func TestScore4Exhaustive(t *testing.T) {
	name := os.Getenv("CVSS4_OFFICIAL")
	if name == "" {
		t.Skip("no answers of the reference calculator")
	}
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 110096 { // 104976 base + 5120 BT/BTE
		t.Fatalf("%d vectors", len(lines))
	}
	words := map[string]string{"moderate": "medium", "none": "unknown"} // FIRST's words and ours
	for _, line := range lines {
		want := strings.Split(line, "\t")
		band := cmp.Or(words[want[2]], want[2])
		tenths, err := strconv.ParseFloat(want[1], 64)
		if err != nil {
			t.Fatal(line, err)
		}
		if got, ok := Score4(want[0]); !ok || got != tenths/10 || Band(got) != band {
			t.Errorf("%s => %v %v", line, got, ok)
		}
	}
}

func TestScore4Validation(t *testing.T) {
	const good = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	if got, ok := Score4(good); !ok || got != 9.3 {
		t.Fatalf("%v %v", got, ok)
	}
	if got, ok := Score4(strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(good, "VC:H", "VC:N"), "VI:H", "VI:N"), "VA:H", "VA:N")); !ok || got != 0 {
		t.Errorf("no impact => %v %v", got, ok)
	}
	for _, vector := range []string{
		"", "CVSS:4.0", "CVSS:3.1" + good[8:], good + "/", good + " ", good + "\n",
		strings.Replace(good, "/AT:N", "", 1), strings.Replace(good, "/SA:N", "", 1),
		strings.Replace(good, "AV:N/AC:L", "AC:L/AV:N", 1), strings.Replace(good, "AV:N", "AV:X", 1),
		strings.Replace(good, "AV:N", "AV:N:N", 1), good + "/E:A/E:A", good + "/CR:H/E:A", good + "/E:Z", good + "/ZZ:X",
		good + "/U:red", good + "/U:",
	} {
		if got, ok := Score4(vector); ok {
			t.Errorf("%q => %v", vector, got)
		}
	}
}
