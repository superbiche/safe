package runhistory

import (
	"testing"
	"time"
	_ "time/tzdata"
)

func TestRelativeCutoff(t *testing.T) {
	zone := func() (*time.Location, error) { return time.LoadLocation("Europe/Paris") }
	loc, err := zone()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		stamp, expr string
		seconds     int64
	}{
		{"2026-03-29 12:00", "1 day ago", 23 * 3600},
		{"2026-03-29 12:00", "24 hours ago", 24 * 3600},
		{"2026-10-25 12:00", "1 day ago", 25 * 3600},
		{"2026-10-25 12:00", "1 week ago", 169 * 3600},
		{"2026-03-30 02:30", "1 day ago", -1},
		{"2026-10-26 02:30", "1 day ago", -1},
		{"2026-10-26 02:30", "0 weeks ago", 0},
		{"2026-10-26 02:30", "60 minutes ago", 3600},
		{"2026-10-26 02:30", "9223372036854775807 hours ago", -1},
		{"2026-10-26 02:30", "1 month ago", -1},
	} {
		now, err := time.ParseInLocation("2006-01-02 15:04", tc.stamp, loc)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := RelativeCutoff(tc.expr, now, zone)
		if ok != (tc.seconds >= 0) || ok && now.Unix()-got != tc.seconds {
			t.Errorf("%s %s: %d %v", tc.stamp, tc.expr, now.Unix()-got, ok)
		}
	}
}
