package runhistory

import (
	"regexp"
	"strconv"
	"time"
)

var relative = regexp.MustCompile(`^([0-9]+) (second|minute|hour|day|week)s? ago$`)

// RelativeCutoff handles the common subset of Since's output. Leave
// nonstandard expressions and unusually large counts to GNU date.
func RelativeCutoff(expr string, now time.Time, zone func() (*time.Location, error)) (int64, bool) {
	m := relative.FindStringSubmatch(expr)
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseInt(m[1], 10, 63)
	if err != nil {
		return 0, false
	}
	switch m[2] {
	case "day", "week":
		// Bound calendar arithmetic even on a 32-bit host.
		if n > 365*10000 {
			return 0, false
		}
		if m[2] == "week" {
			n *= 7
		}
		if n == 0 {
			return now.Unix(), true
		}
		loc, err := zone()
		if err != nil {
			return 0, false
		}
		local := now.In(loc)
		then := local.AddDate(0, 0, -int(n))
		// A gap or a repeated wall-clock time needs the host's exact
		// normalization rules. Use the same parser as the shell there.
		if then.Hour() != local.Hour() || then.Minute() != local.Minute() || then.Second() != local.Second() {
			return 0, false
		}
		_, offset := then.Zone()
		for _, near := range []time.Time{then.Add(-24 * time.Hour), then.Add(24 * time.Hour)} {
			_, other := near.Zone()
			if offset != other {
				_, actual := then.Add(time.Duration(offset-other) * time.Second).Zone()
				if actual == other {
					return 0, false
				}
			}
		}
		return then.Unix(), true
	default:
		scale := int64(1)
		if m[2] == "minute" {
			scale = 60
		} else if m[2] == "hour" {
			scale = 3600
		}
		if n > (1<<63-1)/scale || now.Unix() < (-1<<63)+n*scale {
			return 0, false
		}
		return now.Unix() - n*scale, true
	}
}
