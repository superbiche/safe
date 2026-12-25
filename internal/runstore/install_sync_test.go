package runstore

import (
	"crypto/sha256"
	"fmt"
	"reflect"
	"testing"
)

func TestInstallDecisions(t *testing.T) {
	host := []byte(`{"packages":{
		"pin":{"version":"1.0.0","ecosystem":"npm","sha":"x","block_override":{"accepted":"2026-01-01","advisories":["GHSA-01"]}},
		"peer":{"version":"1","sha":"x","followed_from":"peer"},
		"private":{"version":"1","sha":"x"}
	}}`)
	known := []byte(`{"packages":{
		"bun:rulesync":{"version":"52.0.0","source":"implicit-default","verdict":"GO"},
		"npm:private":{"version":"1","source":"implicit-default","verdict":"GO"},
		"py:ok":{"version":"2","source":"implicit-default","verdict":"WARN_TOLERATED"},
		"npm:peer":{"version":"1","source":"implicit-default","verdict":"ALLOWED_VIA_FOLLOWED_INSTALL"},
		"npm:copy":{"version":"1","source":"implicit-default","verdict":"ALLOWED_VIA_FOLLOWED_GRANT"},
		"npm:legacy":{"version":"1","verdict":"GO"},
		"npm:alt":{"version":"1","source":"explicit:other","verdict":"GO"},
		"npm:range":{"version":"1.x","source":"implicit-default","verdict":"GO"},
		"rust:serde":{"version":"1.0.200","source":"implicit-default","verdict":"GO"},
		"php:a/b":{"version":"3.1.0","source":"implicit-default","verdict":"GO"}
	},"approvals":{"npm:rulesync":[
		{"version":"52.0.0","source":"implicit-default","decision":"GO_SOCKET_CONFIRMED"},
		{"version":"53.0.0","source":"implicit-default","decision":"WARN_TTY_OVERRIDE"},
		{"version":"54.0.0","source":"implicit-default","decision":"BLOCK_TTY_OVERRIDE"},
		{"version":"55.0.0","source":"implicit-default","decision":"SOCKET_RATE_LIMIT_COMMAND_OVERRIDE"},
		{"version":"56.0.0","source":"implicit-default","decision":"INFRA_TTY_OVERRIDE"},
		{"version":"57.0.0","source":"implicit-default"},
		{"version":"59.0.0","source":"implicit-default","decision":"BLOCK_TTY_OVERRIDE","advisories":["GHSA-02"]},
		{"version":"58.0.0","source":"explicit:other","decision":"GO_SOCKET_CONFIRMED"}
	]},"closure_confirmed":{"npm:child@1.0.0":{"ecosystem":"npm","name":"child","version":"1.0.0","source":"implicit-default","advisories":["GHSA-03"],"wait":true,"first_allowed":"2026-01-01T00:00:00+00:00","last_used":"2026-01-01"}}}`)
	public := func(_, name string) bool { return name != "private" }
	got, err := InstallDecisions(host, known, true, public)
	source := fmt.Sprintf("%x", sha256.Sum256([]byte("explicit:other")))
	want := []InstallDecision{
		{identity: identity{"cargo", "serde", "1.0.200"}},
		{identity: identity{"composer", "a/b", "3.1.0"}},
		{identity: identity{"npm", "alt", "1"}, Source: source},
		{identity: identity{"npm", "pin", "1.0.0"}, Advisories: []string{"GHSA-01"}},
		{identity: identity{"npm", "rulesync", "52.0.0"}},
		{identity: identity{"npm", "rulesync", "53.0.0"}},
		{identity: identity{"npm", "rulesync", "58.0.0"}, Source: source},
		{identity: identity{"npm", "rulesync", "59.0.0"}, Advisories: []string{"GHSA-02"}},
		{identity: identity{"python", "ok", "2"}},
		{identity: identity{"npm", "child", "1.0.0"}, Closure: true, Wait: true, Advisories: []string{"GHSA-03"}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal(got, err)
	}
	for _, bad := range []string{`{"packages":{},"packages":{}}`, `{"packages":{},"approvals":[]}`, `{}`} {
		if _, err := InstallDecisions(host, []byte(bad), true, public); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestInstallDecisionsClosure(t *testing.T) {
	known := []byte(`{"packages":{},"approvals":{"npm:child":[
		{"version":"1.0.0","source":"implicit-default","decision":"TOLERATED_WARN_TTY_OVERRIDE","scope":"closure"},
		{"version":"2.0.0","source":"implicit-default","decision":"BLOCK_TTY_OVERRIDE","scope":"closure","advisories":["GHSA-1"],"closure":{"advisories":["GHSA-2"],"wait":true}},
		{"version":"3.0.0","source":"implicit-default","decision":"TOLERATED_WARN_TTY_OVERRIDE","scope":"bogus"},
		{"version":"4.0.0","source":"explicit:other","decision":"BLOCK_TTY_OVERRIDE","scope":"closure","advisories":["GHSA-1"]}
	]}}`)
	for _, lane := range []bool{false, true} {
		got, err := InstallDecisions([]byte(`{"packages":{}}`), known, lane, func(string, string) bool { return true })
		var want = []InstallDecision{}
		if lane {
			want = append(want, InstallDecision{identity: identity{"npm", "child", "2.0.0"}, Closure: true, ClosureBlock: true, Advisories: []string{"GHSA-1"}},
				InstallDecision{identity: identity{"npm", "child", "2.0.0"}, Closure: true, Wait: true, Advisories: []string{"GHSA-2"}})
		}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal(got, err)
		}
	}
}
