package cvss

import (
	_ "embed"
	"math"
	"strconv"
	"strings"
	"sync"
)

// The scores of the 270 macro vectors, and the equations of Score4, come from
// the CVSS v4.0 calculator of FIRST, commit
// c5b0d409ae9f57c44264c6ce5f27d89298e1d32a (BSD-2-Clause).
//
//go:embed cvss4.txt
var macroScores string

var macros = sync.OnceValue(func() map[string]float64 {
	table := map[string]float64{}
	for line := range strings.Lines(macroScores) {
		macro, score, _ := strings.Cut(strings.TrimSpace(line), " ")
		table[macro], _ = strconv.ParseFloat(score, 64)
	}
	return table
})

// metrics4 lists the metrics of a CVSS v4.0 vector in the order a vector must
// hold them. The first eleven are mandatory.
var metrics4 = []struct{ name, values string }{
	{"AV", "N A L P"}, {"AC", "L H"}, {"AT", "N P"}, {"PR", "N L H"}, {"UI", "N P A"},
	{"VC", "H L N"}, {"VI", "H L N"}, {"VA", "H L N"}, {"SC", "H L N"}, {"SI", "H L N"}, {"SA", "H L N"},
	{"E", "X A P U"}, {"CR", "X H M L"}, {"IR", "X H M L"}, {"AR", "X H M L"},
	{"MAV", "X N A L P"}, {"MAC", "X L H"}, {"MAT", "X N P"}, {"MPR", "X N L H"}, {"MUI", "X N P A"},
	{"MVC", "X H L N"}, {"MVI", "X H L N"}, {"MVA", "X H L N"},
	{"MSC", "X H L N"}, {"MSI", "X S H L N"}, {"MSA", "X S H L N"},
	{"S", "X N P"}, {"AU", "X N Y"}, {"R", "X A U I"}, {"V", "X D C"}, {"RE", "X L M H"}, {"U", "X Clear Green Amber Red"},
}

const mandatory4 = 11

// parse4 reads a vector into the metrics the score uses: a modified metric
// replaces its base metric, and one that is not defined has its default.
func parse4(vector string) (map[string]string, bool) {
	fields := strings.Split(vector, "/")
	if fields[0] != "CVSS:4.0" {
		return nil, false
	}
	given, next := map[string]string{}, 0
	for _, field := range fields[1:] {
		name, value, _ := strings.Cut(field, ":")
		at := next
		for at < len(metrics4) && metrics4[at].name != name {
			at++
		}
		if at == len(metrics4) || at != next && next < mandatory4 || !oneOf(metrics4[at].values, value) {
			return nil, false
		}
		given[name], next = value, at+1
	}
	if next < mandatory4 {
		return nil, false
	}
	m := map[string]string{"E": "A", "CR": "H", "IR": "H", "AR": "H"}
	for name, value := range given {
		if value != "X" {
			m[name] = value
		}
	}
	for _, metric := range metrics4[:mandatory4] {
		if value := m["M"+metric.name]; value != "" {
			m[metric.name] = value
		}
	}
	return m, true
}

func oneOf(values, value string) bool {
	for v := range strings.FieldsSeq(values) {
		if v == value {
			return true
		}
	}
	return false
}

// macro is the vector's equivalence class: one digit for each of the six
// equations of the specification.
func macro(m map[string]string) [6]int {
	is := func(value string, names ...string) (n int) {
		for _, name := range names {
			if m[name] == value {
				n++
			}
		}
		return n
	}
	pick := func(first, second bool) int {
		switch {
		case first:
			return 0
		case second:
			return 1
		}
		return 2
	}
	var eq [6]int
	eq[0] = pick(is("N", "AV", "PR", "UI") == 3, is("N", "AV", "PR", "UI") > 0 && m["AV"] != "P")
	eq[1] = pick(m["AC"] == "L" && m["AT"] == "N", true)
	eq[2] = pick(is("H", "VC", "VI") == 2, is("H", "VC", "VI", "VA") > 0)
	eq[3] = pick(is("S", "SI", "SA") > 0, is("H", "SC", "SI", "SA") > 0)
	eq[4] = pick(m["E"] == "A", m["E"] == "P")
	eq[5] = pick(is("H", "CR", "VC") == 2 || is("H", "IR", "VI") == 2 || is("H", "AR", "VA") == 2, true)
	return eq
}

func macroScore(eq [6]int) (float64, bool) {
	key := make([]byte, len(eq))
	for i, level := range eq {
		key[i] = byte('0' + level)
	}
	score, ok := macros()[string(key)]
	return score, ok
}

// highest holds, for each equation, the most severe vectors of each of its
// levels. The third and the sixth equation are read together.
var highest = struct {
	eq1, eq2, eq4 [][]string
	eq36          [3][2][]string
}{
	eq1: [][]string{
		{"AV:N/PR:N/UI:N"},
		{"AV:A/PR:N/UI:N", "AV:N/PR:L/UI:N", "AV:N/PR:N/UI:P"},
		{"AV:P/PR:N/UI:N", "AV:A/PR:L/UI:P"},
	},
	eq2: [][]string{{"AC:L/AT:N"}, {"AC:H/AT:N", "AC:L/AT:P"}},
	eq36: [3][2][]string{
		{{"VC:H/VI:H/VA:H/CR:H/IR:H/AR:H"}, {"VC:H/VI:H/VA:L/CR:M/IR:M/AR:H", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M"}},
		{
			{"VC:L/VI:H/VA:H/CR:H/IR:H/AR:H", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H"},
			{
				"VC:L/VI:H/VA:L/CR:H/IR:M/AR:H", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M", "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M",
				"VC:H/VI:L/VA:L/CR:M/IR:H/AR:H", "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M",
			},
		},
		{nil, {"VC:L/VI:L/VA:L/CR:H/IR:H/AR:H"}},
	},
	eq4: [][]string{{"SC:H/SI:S/SA:S"}, {"SC:H/SI:H/SA:H"}, {"SC:L/SI:L/SA:L"}},
}

// Depth of each level, in steps of a metric.
var (
	depth1  = [3]float64{1, 4, 5}
	depth2  = [2]float64{1, 2}
	depth36 = [3][2]float64{{7, 6}, {8, 8}, {0, 10}}
	depth4  = [3]float64{6, 5, 4}
)

// step is what one step of a metric weighs. An exact half of the score rounds
// as in the calculator of FIRST only when every sum is made of the same tenths,
// in the same order.
const step = 0.1

// steps orders the values of a metric from the most severe one.
var steps = map[string]string{
	"AV": "NALP", "PR": "NLH", "UI": "NPA", "AC": "LH", "AT": "NP",
	"VC": "HLN", "VI": "HLN", "VA": "HLN", "SC": "SHLN", "SI": "SHLN", "SA": "SHLN",
	"CR": "HML", "IR": "HML", "AR": "HML",
}

var weight = [...]float64{0, 0.1, 0.2, 0.3}

// distance4 sums the steps between the vector and the first of the given
// vectors that is at least as severe in every metric.
func distance4(m map[string]string, vectors []string) (float64, bool) {
	for _, vector := range vectors {
		total, above := 0.0, true
		for field := range strings.SplitSeq(vector, "/") {
			name, value, _ := strings.Cut(field, ":")
			own, top := strings.Index(steps[name], m[name]), strings.Index(steps[name], value)
			above = above && own >= top
			total += weight[own] - weight[top]
		}
		if above {
			return total, true
		}
	}
	return 0, false
}

// Score4 returns the score of a CVSS 4.0 vector. It refuses a vector the
// specification does: a missing, unknown, invalid, repeated or misplaced
// metric.
func Score4(vector string) (float64, bool) {
	m, ok := parse4(vector)
	if !ok {
		return 0, false
	}
	harmless := true
	for _, name := range []string{"VC", "VI", "VA", "SC", "SI", "SA"} {
		harmless = harmless && m[name] == "N"
	}
	if harmless {
		return 0, true
	}
	eq := macro(m)
	value, ok := macroScore(eq)
	if !ok {
		return 0, false
	}
	// Each equation lowers the score by the part of its level the vector has
	// already gone through.
	var lowered float64
	count := 0
	lower := func(next float64, exists bool, distance, depth float64) {
		if exists {
			lowered += (value - next) * (distance / (depth * step))
			count++
		}
	}
	raised := func(levels ...int) (float64, bool) {
		next := eq
		for _, level := range levels {
			next[level]++
		}
		return macroScore(next)
	}
	d1, ok1 := distance4(m, highest.eq1[eq[0]])
	d2, ok2 := distance4(m, highest.eq2[eq[1]])
	d36, ok36 := distance4(m, highest.eq36[eq[2]][eq[5]])
	d4, ok4 := distance4(m, highest.eq4[eq[3]])
	if !ok1 || !ok2 || !ok36 || !ok4 {
		return 0, false
	}
	next, exists := raised(0)
	lower(next, exists, d1, depth1[eq[0]])
	next, exists = raised(1)
	lower(next, exists, d2, depth2[eq[1]])
	switch {
	case eq[2] == 0 && eq[5] == 0:
		a, okA := raised(5)
		b, okB := raised(2)
		next, exists = max(a, b), okA || okB
	case eq[5] == 1:
		next, exists = raised(2)
	default:
		next, exists = raised(5)
	}
	lower(next, exists, d36, depth36[eq[2]][eq[5]])
	next, exists = raised(3)
	lower(next, exists, d4, depth4[eq[3]])
	// The exploit maturity has no steps inside a level.
	_, exists = raised(4)
	lower(value, exists, 0, 1)
	if count > 0 {
		value -= lowered / float64(count)
	}
	return math.Round(min(max(value, 0), 10)*10) / 10, true
}
