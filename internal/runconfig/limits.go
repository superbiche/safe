package runconfig

import (
	"os"
	"regexp"
	"strconv"
	"strings"
)

type Limit struct {
	Key, Input, Value string
}

var cpuNumber = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)

func integer(s string, low, high int) (int, bool) {
	if s == "" || strings.Trim(s, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 32)
	return int(n), err == nil && n >= uint64(low) && n <= uint64(high)
}

// Limits preserves warning order and spelling. Empty and false values
// select the configured defaults before validation, just like jq // empty.
func (c Config) Limits(cpus int) ([]Limit, error) {
	if cpus < 1 {
		return nil, os.ErrInvalid
	}
	sandbox, _ := c["sandbox"].(map[string]any)
	out := []Limit{
		{Key: "pids_limit", Input: "256"},
		{Key: "memory", Input: "2g"},
		{Key: "cpus", Input: "2"},
		{Key: "ulimit_nofile", Input: "1024:1024"},
		{Key: "timeout_seconds", Input: "300"},
	}
	for i := range out {
		l := &out[i]
		if v := sandbox[l.Key]; v != nil && v != false {
			s, err := scalar(v)
			if err != nil {
				return nil, err
			}
			if s != "" && s != "null" {
				l.Input = s
			}
		}
		l.Value = selectLimit(l.Key, l.Input, cpus)
	}
	return out, nil
}

func selectLimit(key, s string, cpus int) string {
	switch key {
	case "pids_limit":
		if _, ok := integer(s, 16, 4096); ok {
			return s
		}
		return "256"
	case "memory":
		if len(s) > 1 {
			unit := s[len(s)-1:]
			num := s[:len(s)-1]
			switch unit {
			case "m", "M":
				if _, ok := integer(num, 256, 16384); ok {
					return num + "m"
				}
			case "g", "G":
				if _, ok := integer(num, 1, 16); ok {
					return num + "g"
				}
			}
		}
		return "2g"
	case "cpus":
		if cpuNumber.MatchString(s) {
			if n, err := strconv.ParseFloat(s, 64); err == nil && n >= 0.5 && n <= float64(cpus) {
				return s
			}
		}
		return strconv.Itoa(min(cpus, 2))
	case "ulimit_nofile":
		a, b, pair := strings.Cut(s, ":")
		if !pair {
			b = a
		}
		soft, ok := integer(a, 64, 65536)
		hard, ok2 := integer(b, 64, 65536)
		if ok && ok2 && soft <= hard {
			return a + ":" + b
		}
		return "1024:1024"
	case "timeout_seconds":
		if _, ok := integer(s, 30, 3600); ok {
			return s
		}
		return "300"
	}
	return ""
}
