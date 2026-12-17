package releasestate

import (
	"slices"
	"strings"
	"testing"
)

func TestReleaseRecord(t *testing.T) {
	const flags = `"install_flags":["--run","--no-wrappers","--run"]`
	doc := `{"schema":"safe-release-follow/1","checkout":"/a/é b",` + flags + `,"x":"` + strings.Repeat("x", 160000) + `"}`
	for _, override := range []bool{false, true} {
		dir, got, err := Record(doc, override)
		want := "/a/é b"
		if override {
			want = ""
		}
		if err != nil || dir != want || !slices.Equal(got, []string{"--run", "--no-wrappers", "--run"}) {
			t.Fatal(dir, got, err)
		}
	}
	for _, path := range []string{`null`, `"relative"`, `"/a\n"`, `"/a\u0000b"`, `"/a\r"`, `true`} {
		doc := `{"checkout":` + path + `,` + flags + `}`
		if _, _, err := Record(doc, false); err == nil {
			t.Errorf("accepted %s", path)
		}
		if _, _, err := Record(doc, true); err != nil {
			t.Errorf("override %s", path)
		}
	}
	for _, raw := range []string{`{}`, `null`, `[]`, `{` + flags + `} {}`, `{` + flags + `,"schema":"other"}`, `{` + flags + `,"install\u005fflags":["--run"]}`,
		`{` + flags + `,"a":{"b":1,"b":2}}`, `{` + flags + `,"a":"` + "\xff" + `"}`,
		`{"Install_flags":["--all"]}`, `{"install_flags":[]}`, `{"install_flags":[null]}`,
		`{"install_flags":["--all","--home-dir"]}`, `{"install_flags":["--all\n"]}`} {
		if _, _, err := Record(raw, true); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestReleaseUnion(t *testing.T) {
	for _, tc := range []struct{ a, b, want string }{
		{"--run", "", "--run"},
		{"--review-timer", "--run", "--run --review-timer"},
		{"--no-wrappers", "--run --review-timer", "--no-wrappers --review-timer"},
		{"--wrappers", "--no-wrappers --review-timer", "--all --review-timer"},
		{"--no-wrappers", "--all", "--all"},
		{"--run --run", "--audit", "--no-wrappers"},
		{"--wrappers", "--run", "--run --wrappers"},
		{"--agent-skills --audit --tools-scan-timer", "--with-completions --review-timer --tools-scan-timer --audit", "--audit --review-timer --tools-scan-timer --with-completions --agent-skills"},
	} {
		a, b := strings.Fields(tc.a), strings.Fields(tc.b)
		for _, got := range [][]string{Union(a, b), Union(b, a), Union(Union(a, b), a)} {
			if strings.Join(got, " ") != tc.want {
				t.Errorf("%+v => %v", tc, got)
			}
		}
	}
}

func TestReleaseStatus(t *testing.T) {
	const instant = "2026-03-01T00:00:00Z"
	const now = 1772323200
	raw, err := Compose(instant, "1.2.3", "", "nothing-newer")
	if err != nil || string(raw) != `{"schema":"safe-release-follow/1","time":"2026-03-01T00:00:00Z","installed_before":"1.2.3","candidate":null,"verdict":"nothing-newer"}` {
		t.Fatal(string(raw), err)
	}
	for delta, age := range map[int64]string{-1: "0s", 0: "0s", 59: "59s", 60: "1m", 3599: "59m", 3600: "1h", 86399: "23h", 86400: "1d", 259200: "3d", 259201: "3d"} {
		line, warning, err := Report(string(raw), now+delta)
		if err != nil || line != "release follow: nothing-newer "+age+" ago" || (warning != "") != (delta > 259200) {
			t.Error(delta, line, warning, err)
		}
	}
	for _, verdict := range []string{"installed", "refused"} {
		raw, err := Compose("2026-02-28T19:00:00-05:00", "1.2.3", "v1.2.4", verdict)
		if err != nil || !strings.Contains(string(raw), `"candidate":"v1.2.4"`) {
			t.Fatal(string(raw), err)
		}
		line, warning, err := Report(string(raw), now+4*86400)
		if err != nil || line != "release follow: "+verdict+" 4d ago" || strings.Contains(warning, "refused") != (verdict == "refused") {
			t.Error(line, warning, err)
		}
	}
	for _, bad := range []string{instant + "\n", "2026-02-29T00:00:00Z", "2026-01-01T00:00:00+00:60", "yesterday"} {
		if _, err := Compose(bad, "1.0.0", "", "refused"); err == nil {
			t.Error(bad)
		}
	}
	doc := string(raw)
	for _, bad := range []string{doc + doc, strings.Replace(doc, "nothing-newer", "other", 1), strings.Replace(doc, "null", "false", 1), strings.Replace(doc, "time", "Time", 1), strings.Replace(doc, "/1", "/2", 1), strings.Replace(doc, "}", `,"verdict":"other"}`, 1)} {
		if _, _, err := Report(bad, now); err == nil {
			t.Error(bad)
		}
	}
}
