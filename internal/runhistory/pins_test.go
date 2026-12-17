package runhistory

import (
	"os"
	"testing"
	"time"
)

func TestReviewPins(t *testing.T) {
	now := time.Date(2026, 1, 3, 0, 0, 0, 0, time.FixedZone("local", 3600))
	path := t.TempDir() + "/store"
	if rows, err := ReviewPins(path, now); err != nil || len(rows) != 0 {
		t.Fatal(rows, err)
	}
	for _, raw := range []string{"", `{}`, `{"packages":[]}`, `{"packages":{"x":{},"x":null}}`, `{"packages":{}} {}`, `{"packages":{"x\u0000y":{}}}`} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReviewPins(path, now); err == nil {
			t.Fatal(raw)
		}
	}
	data := `{"packages":{"z":{"version":"1","added":"2026-01-01"},"b":null,"c":{"version":12},"--bad":{"version":"2"},"a":{"version":"2","ecosystem":"python","added":"2026-01-01T22:00:00Z"}}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	rows, err := ReviewPins(path, now)
	if err != nil || len(rows) != 5 || rows[0].Name != "z" || rows[0].AgeDays != 2 || rows[0].Ecosystem != "npm" || rows[4].AgeDays != 1 || rows[4].Ecosystem != "python" {
		t.Fatal(rows, err)
	}
	for i, s := range []string{"unaudited", "unknown", "unknown", "unknown", "unaudited"} {
		if rows[i].Status != s || rows[i].Audit.Exit != -1 {
			t.Fatal(rows)
		}
	}
}
