package scanreport

import "testing"

func TestSinceExpression(t *testing.T) {
	for spec, want := range map[string]string{
		"5s": "5 seconds ago", "12m": "12 minutes ago", "0h": "0 hours ago", "0001d": "1 days ago",
		"08w": "8 weeks ago", "010w": "10 weeks ago", "1w": "1 weeks ago",
		"2026-03-01": "2026-03-01", "2026-03-01T10:01:02+01:00": "2026-03-01T10:01:02+01:00",
		"2 days": "2 days", "last Monday": "last Monday", "@0": "@0", "invalid\n": "invalid\n",
	} {
		if got, err := SinceExpression(spec); err != nil || got != want {
			t.Errorf("%q: %q, %v", spec, got, err)
		}
	}
	for _, bad := range []string{"1-2w", "2h3m", "12ww", "9223372036854775808w"} {
		if _, err := SinceExpression(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
