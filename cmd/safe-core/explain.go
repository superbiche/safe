package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/superbiche/safe/docs/contract"
	"github.com/superbiche/safe/internal/host"
)

// explainCommand prints the contract of the gate, which this binary holds.
func explainCommand(h *host.Host, args []string) int {
	body := contract.JSON()
	switch {
	case len(args) == 0:
		var doc explanation
		if err := json.Unmarshal([]byte(body), &doc); err != nil {
			h.Errorf("safe: explain: %v", err)
			return 1
		}
		body = doc.text()
	case len(args) != 1 || args[0] != "--json":
		h.Errorf("usage: safe explain [--json]")
		return 2
	}
	if _, err := io.WriteString(h.Stdout, body); err != nil {
		return 1
	}
	return 0
}

type explanation struct {
	Title, Intro           string
	OneRule                string                                `json:"one_rule"`
	Gated                  []struct{ Surface, Mechanism string } `json:"gated_surfaces"`
	Audited                string                                `json:"audited_subcommands"`
	Passthrough            string
	Refusal                string  `json:"refusal_format"`
	Note                   *string `json:"refusal_note"`
	Preflight, Environment *string
	Codes                  []struct {
		Code    int
		Meaning string
	} `json:"exit_codes"`
	Resolution struct {
		Rule  string
		Never string `json:"never_latest"`
	} `json:"version_resolution"`
	Rules      []string `json:"agent_rules"`
	Escalation []struct{ Situation, Action string }
	Report     struct{ Command, Contract string }  `json:"report_fp"`
	Allow      []struct{ Command, Purpose string } `json:"allow_flows"`
}

// Keep the existing jq renderer's line breaks. Its length calculation
// counts Unicode code points in the words, excluding earlier separators.
func wrapExplanation(s string, width int, indent string) string {
	var b strings.Builder
	b.WriteString(indent)
	room := width - utf8.RuneCountInString(indent)
	used := -1
	for word := range strings.SplitSeq(s, " ") {
		size := utf8.RuneCountInString(word)
		if used+1+size > room {
			b.WriteByte('\n')
			b.WriteString(indent)
			used = -1
		}
		if used < 0 {
			used = 0
		} else {
			b.WriteByte(' ')
		}
		b.WriteString(word)
		used += size
	}
	return b.String()
}

func (d *explanation) text() string {
	var b strings.Builder
	line := func(s string) { b.WriteString(s); b.WriteByte('\n') }
	para := func(s string) { line(wrapExplanation(s, 70, "  ")) }
	detail := func(s string) { line(wrapExplanation(s, 68, "    ")) }
	line("safe: " + strings.TrimPrefix(d.Title, "safe: "))
	line("")
	line(wrapExplanation(d.Intro, 72, ""))
	line("")
	line(wrapExplanation(d.OneRule, 72, ""))
	line("")
	line("WHAT IS GATED")
	for _, g := range d.Gated {
		line("  " + g.Surface)
		detail(g.Mechanism)
	}
	line("\n  audited subcommands")
	detail(d.Audited)
	line("\n  passthrough")
	detail(d.Passthrough)
	line("\nHOW A REFUSAL LOOKS")
	line("  " + d.Refusal)
	if d.Note != nil {
		para(*d.Note)
	}
	if d.Preflight != nil {
		line("\nPREFLIGHT")
		para(*d.Preflight)
	}
	line("\nEXIT CODES (0/10/20 are package-audit verdicts; 100-104 policy refusals; 127 a genuinely missing command)")
	for _, code := range d.Codes {
		fmt.Fprintf(&b, "  %d  %s\n", code.Code, code.Meaning)
	}
	line("\nVERSION RESOLUTION")
	para(d.Resolution.Rule)
	para(d.Resolution.Never)
	if d.Environment != nil {
		line("\nWHAT SAFE HOLDS AGAINST YOUR ENVIRONMENT")
		para(*d.Environment)
	}
	line("\nWHAT AN AGENT SHOULD DO")
	for i, rule := range d.Rules {
		fmt.Fprintf(&b, "  %d. %s\n", i+1, strings.TrimLeft(wrapExplanation(rule, 66, "     "), " "))
	}
	line("\nWHEN TO ESCALATE")
	for _, e := range d.Escalation {
		line("  " + e.Situation)
		detail(e.Action)
	}
	line("\nSUSPECTED FALSE POSITIVE")
	line("  " + d.Report.Command)
	para(d.Report.Contract)
	line("\nOPERATOR ALLOW FLOWS")
	for _, a := range d.Allow {
		line("  " + a.Command)
		line("      " + a.Purpose)
	}
	return b.String()
}
