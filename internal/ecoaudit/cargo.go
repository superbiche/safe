package ecoaudit

import (
	"math"
	"strings"
)

// Match the standalone SSH helper's cvss3_band for Cargo report counts,
// including its conservative high fallback for incomplete vectors.
func cargoBand(vector string) string {
	m := map[string]string{}
	for _, field := range strings.Split(vector, "/") {
		if k, v, ok := strings.Cut(field, ":"); ok && !strings.Contains(v, ":") {
			m[k] = v
		}
	}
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
		return "high"
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-.029) - 3.25*math.Pow(iss-.02, 15)
	}
	if impact <= 0 {
		return "unknown"
	}
	score := impact + 8.22*av*ac*pr*ui
	if changed {
		score *= 1.08
	}
	switch n := math.Ceil(score * 10); {
	case n >= 90:
		return "critical"
	case n >= 70:
		return "high"
	case n >= 40:
		return "medium"
	default:
		return "low"
	}
}
