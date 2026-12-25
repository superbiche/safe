package cvss

import (
	"strings"
	"testing"
)

func TestBand3(t *testing.T) {
	for vector, want := range map[string]string{
		"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": "critical",
		"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": "high",
		"AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N": "medium",
		"AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": "low",
		"AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": "unknown",
		"AV:N/AC:L/PR:N/UI:N/S:U/C:X/I:H/A:H": "high",
		"AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:H":     "unknown",
		"AV:P/AC:H/PR:H/UI:R/S:X/C:L/I:N/A:N": "unknown",
		// Two readers can disagree on these, so they are not low.
		"CVSS:3.1/AV:N/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": "high",
		"CVSS:3.9/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N":      "high",
	} {
		if got := Band3(vector); got != want {
			t.Errorf("%s => %s, want %s", vector, got, want)
		}
	}
}

func TestBand(t *testing.T) {
	for score, want := range map[float64]string{
		-1: "unknown", 0: "unknown", 0.1: "low", 3.9: "low", 4: "medium", 6.9: "medium",
		7: "high", 8.9: "high", 9: "critical", 10: "critical",
	} {
		if got := Band(score); got != want {
			t.Errorf("%v => %s, want %s", score, got, want)
		}
	}
}

// The base scores FIRST publishes in its example documents:
// https://www.first.org/cvss/v3-0/examples and /v3-1/examples.
func TestScore3PublishedExamples(t *testing.T) {
	for _, tc := range []struct {
		vector string
		want   float64
	}{
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1}, // CVE-2013-1937
		{"CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4}, // CVE-2013-0375
		{"CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1}, // CVE-2014-3566
		{"CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9}, // CVE-2012-1516
		{"CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8}, // CVE-2012-0384
		{"CVSS:3.0/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4}, // CVE-2014-9253
		{"CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:L", 4.2}, // CVE-2009-0783
		{"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2}, // CVE-2012-0384
		{"CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8}, // CVE-2015-1098
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5}, // CVE-2014-0160
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8}, // CVE-2014-6271
		{"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:H/A:N", 6.8}, // CVE-2008-1447
		{"CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 6.8}, // CVE-2014-2005
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N", 5.8}, // CVE-2010-0467
		{"CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:H", 9.3}, // CVE-2013-6014
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H", 9.0}, // CVE-2019-7551
		{"CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N", 4.6}, // CVE-2014-2019
		{"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", 7.4}, // CVE-2014-0224
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H", 9.6}, // CVE-2012-5376
		{"CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", 8.2}, // CVE-2016-5729
	} {
		if got, ok := Score3(tc.vector); !ok || got != tc.want {
			t.Errorf("%s => %v %v, want %v", tc.vector, got, ok, tc.want)
		}
	}
}

func TestScore3Validation(t *testing.T) {
	const low = "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
	for _, vector := range []string{
		// Any order, and the other two groups. The base score ignores them.
		low, "CVSS:3.1/A:N/I:N/C:L/S:U/UI:R/PR:H/AC:H/AV:P", low + "/E:X/RL:O/RC:C",
		low + "/E:F/RL:X/RC:R/CR:H/IR:M/AR:L/MAV:N/MAC:L/MPR:N/MUI:N/MS:C/MC:H/MI:H/MA:H",
	} {
		if got, ok := Score3(vector); !ok || got != 1.6 {
			t.Errorf("%s => %v %v", vector, got, ok)
		}
	}
	if got, ok := Score3("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N"); !ok || got != 0 {
		t.Errorf("no impact => %v %v", got, ok)
	}
	bad := []string{
		"", "CVSS:3.1", "CVSS:3.1/", strings.TrimPrefix(low, "CVSS:3.1/"), low + "/", "/" + low, low + " ", low + "\n",
		strings.ToLower(low), strings.Replace(low, "/AC", "//AC", 1),
		strings.Replace(low, "S:U", "S:X", 1), strings.Replace(low, "S:U", "S:", 1), strings.Replace(low, "S:U", "S", 1),
		strings.Replace(low, "S:U", "S:UC", 1), strings.Replace(low, "S:U", "S:U:U", 1), strings.Replace(low, "S:U", "s:U", 1),
		// Repeated, with another value or the same, in any group.
		low + "/AV:N", low + "/AV:P", low + "/S:U", low + "/E:X/E:X", low + "/MAV:N/MAV:P",
		low + "/E:Z", low + "/RL:H", low + "/MS:X:X", low + "/XX:N", low + "/:N", low + "/E", low + "/E:",
	}
	for _, version := range []string{"3", "3.", "3.2", "3.9", "3.10", "3.1.0", "2.0", "4.0", "03.1"} {
		bad = append(bad, strings.Replace(low, "3.1", version, 1))
	}
	fields := strings.Split(low, "/")
	for i := 1; i < len(fields); i++ {
		missing := strings.Join(append(append([]string{}, fields[:i]...), fields[i+1:]...), "/")
		name, _, _ := strings.Cut(fields[i], ":")
		bad = append(bad, missing, missing+"/"+name+":X", missing+"/"+name+":Z")
	}
	for _, vector := range bad {
		if got, ok := Score3(vector); ok {
			t.Errorf("%q => %v", vector, got)
		}
	}
}
