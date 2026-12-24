// Package cvss reads the CVSS scores and vectors of advisory reports.
package cvss

import (
	"math"
	"strings"
)

// Band names the severity range of a base score. A score of zero has no
// range: the callers must not take it for a low one.
func Band(score float64) string {
	switch {
	case score >= 9:
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	case score > 0:
		return "low"
	}
	return "unknown"
}

// metrics lists the metrics of a CVSS v3 vector with their values. Table 15 of
// the specification, the same in 3.0 and 3.1. The first eight are mandatory.
var metrics = []struct{ name, values string }{
	{"AV", "NALP"}, {"AC", "LH"}, {"PR", "NLH"}, {"UI", "NR"}, {"S", "UC"}, {"C", "HLN"}, {"I", "HLN"}, {"A", "HLN"},
	{"E", "XHFPU"}, {"RL", "XUWTO"}, {"RC", "XCRU"}, {"CR", "XHML"}, {"IR", "XHML"}, {"AR", "XHML"},
	{"MAV", "XNALP"}, {"MAC", "XLH"}, {"MPR", "XNLH"}, {"MUI", "XNR"}, {"MS", "XUC"}, {"MC", "XNLH"}, {"MI", "XNLH"}, {"MA", "XNLH"},
}

// Score3 returns the base score of a CVSS 3.0 or 3.1 vector. It refuses what
// the specification does: another version, a missing base metric, and an
// unknown, invalid or repeated metric of any group.
func Score3(vector string) (float64, bool) {
	fields := strings.Split(vector, "/")
	if fields[0] != "CVSS:3.0" && fields[0] != "CVSS:3.1" {
		return 0, false
	}
	m := map[string]string{}
	for _, field := range fields[1:] {
		name, value, _ := strings.Cut(field, ":")
		if _, repeated := m[name]; repeated || !valid(name, value) {
			return 0, false
		}
		m[name] = value
	}
	for _, metric := range metrics[:8] {
		if m[metric.name] == "" {
			return 0, false
		}
	}
	return base(m)
}

func valid(name, value string) bool {
	for _, metric := range metrics {
		if metric.name == name {
			return len(value) == 1 && strings.Contains(metric.values, value)
		}
	}
	return false
}

// Band3 reads the v3 vector of an advisory, with or without its prefix and in
// any order. A vector without a scope has two scores, so its band is unknown.
// Any other one that cannot be scored is high, never low.
func Band3(vector string) string {
	m := map[string]string{}
	for _, field := range strings.Split(vector, "/") {
		if k, v, ok := strings.Cut(field, ":"); ok && !strings.Contains(v, ":") {
			m[k] = v
		}
	}
	if m["S"] != "U" && m["S"] != "C" {
		return "unknown"
	}
	score, ok := base(m)
	if !ok {
		return "high"
	}
	return Band(score)
}

// base applies the base score equations of CVSS v3.
func base(m map[string]string) (float64, bool) {
	av := map[string]float64{"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]]
	ac := map[string]float64{"L": .77, "H": .44}[m["AC"]]
	ui := map[string]float64{"N": .85, "R": .62}[m["UI"]]
	changed := m["S"] == "C"
	pr := map[string]float64{"N": .85, "L": .62, "H": .27}[m["PR"]]
	if changed {
		pr = map[string]float64{"N": .85, "L": .68, "H": .5}[m["PR"]]
	}
	weights := map[string]float64{"H": .56, "L": .22, "N": 0}
	c, okC := weights[m["C"]]
	i, okI := weights[m["I"]]
	a, okA := weights[m["A"]]
	if av == 0 || ac == 0 || ui == 0 || pr == 0 || !okC || !okI || !okA {
		return 0, false
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-.029) - 3.25*math.Pow(iss-.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	score := impact + 8.22*av*ac*pr*ui
	if changed {
		score *= 1.08
	}
	// The specification's Roundup: up to one decimal, on integers, so that an
	// inexact 4.0 does not become 4.1.
	n := int(math.Round(min(score, 10) * 100000))
	return float64((n+9999)/10000) / 10, true
}
