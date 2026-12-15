package runconfig

import (
	"strings"
	"testing"
)

func TestLimits(t *testing.T) {
	for _, c := range []struct{ key, raw, want string }{
		{"pids_limit", "15", "256"}, {"pids_limit", "16", "16"}, {"pids_limit", "4096", "4096"}, {"pids_limit", "4097", "256"},
		{"pids_limit", "018", "018"}, {"pids_limit", "18446744073709551632", "256"},
		{"memory", "255m", "2g"}, {"memory", "256M", "256m"}, {"memory", "16384m", "16384m"},
		{"memory", "16385m", "2g"}, {"memory", "0g", "2g"}, {"memory", "1G", "1g"}, {"memory", "16G", "16g"}, {"memory", "17G", "2g"}, {"memory", "1.5g", "2g"},
		{"memory", "18446744073709551617g", "2g"},
		{"cpus", ".5", "2"}, {"cpus", "0.5", "0.5"}, {"cpus", "4", "4"}, {"cpus", "4.1", "2"}, {"cpus", "NaN", "2"},
		{"ulimit_nofile", "63", "1024:1024"}, {"ulimit_nofile", "64", "64:64"}, {"ulimit_nofile", "064:065", "064:065"},
		{"ulimit_nofile", "256:128", "1024:1024"}, {"ulimit_nofile", "64:65536", "64:65536"}, {"ulimit_nofile", "65537", "1024:1024"},
		{"timeout_seconds", "29", "300"}, {"timeout_seconds", "030", "030"}, {"timeout_seconds", "3600", "3600"}, {"timeout_seconds", "3601", "300"},
	} {
		if got := selectLimit(c.key, c.raw, 4); got != c.want {
			t.Errorf("%s=%s: %s, want %s", c.key, c.raw, got, c.want)
		}
	}
	raw := map[string]any{"memory": false, "cpus": "null", "pids_limit": nil, "ulimit_nofile": "", "timeout_seconds": strings.Repeat("9", 100)}
	config := Config{"sandbox": raw}
	limits, err := config.Limits(1)
	if err != nil || len(limits) != 5 {
		t.Fatal(limits, err)
	}
	for i, want := range []string{"256", "2g", "1", "1024:1024", "300"} {
		if limits[i].Value != want {
			t.Errorf("%+v, want %s", limits[i], want)
		}
	}
	raw["memory"] = "1g\x00"
	if _, err := config.Limits(2); err == nil {
		t.Error("framing byte accepted")
	}
	if _, err := config.Limits(0); err == nil {
		t.Error("zero CPUs accepted")
	}
}
