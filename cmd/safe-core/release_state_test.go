package main

import (
	"io"
	"strings"
	"testing"
)

func TestReleaseState(t *testing.T) {
	const record = `{"checkout":"/a b","install_flags":["--run"]}`
	const doc = `{"schema":"safe-release-follow/1","time":"2026-03-01T00:00:00Z","installed_before":"1.2.3","candidate":null,"verdict":"refused"}`
	for _, tc := range []struct {
		op, fields, want string
		rc               int
	}{
		{"record", record + "\x000", "/a b\x00" + `["--run"]`, 0},
		{"record", record + "\x001", "\x00" + `["--run"]`, 0},
		{"record", "{}\x000", "", 1}, {"record", record + "\x00x", "", 3},
		{"archive", "1.2.3\x00 1.2.3\n\x00VERSION\x00end", "1.2.3\x00ok", 0},
		{"archive", "1.2.3\x00v1.2.3\x00VERSION", "1.2.3\x00version", 0},
		{"archive", "1.2.3\x00 1.2.3\x00VERSION\x00x\n/.gitattributes", "1.2.3\x00attributes", 0},
		{"archive", "1.2.3\x00 1.2.3\x00other", "1.2.3\x00invalid", 0},
		{"archive", "1.2.3\x00 1.2.3", "", 3},
		{"fetch", " ! [rejected] beta\x00/repo\x00/work", "origin tag update was rejected; repair with git -C /work fetch --tags --force", 0},
		{"fetch", "output\x00/repo", "", 3},
		{"fetch", "output\x00more\x00/repo\x00/work", "", 3},
		{"compose", "2026-03-01T00:00:00Z\x001.2.3\x00\x00refused", doc, 0},
		{"report", doc + "\x001772323200", "release follow: refused 0s ago\x00release follow last pass refused; run safe release follow", 0},
		{"report", doc + "\x00-1", "", 3}, {"report", "{}\x000", "", 1},
		{"union", `["--run"]` + "\x00" + `["--audit"]`, `["--no-wrappers"]`, 0},
		{"union", "[]\x00null", "", 1}, {"wrong", "", "", 2}, {"report", "{}", "", 3},
	} {
		frame := tc.fields + "\x00end\x00"
		var out strings.Builder
		want := ""
		if tc.rc == 0 {
			want = tc.op + "\x00" + tc.want + "\x00end\x00"
		}
		if rc := releaseState([]string{tc.op}, strings.NewReader(frame), &out); rc != tc.rc || out.String() != want {
			t.Errorf("%s rc=%d %q", tc.op, rc, out.String())
		}
		if tc.rc == 0 {
			if releaseState([]string{tc.op}, strings.NewReader(tc.fields), io.Discard) != 3 {
				t.Error("short frame", tc.op)
			}
			if releaseState([]string{tc.op}, strings.NewReader(frame), releaseTagWriter{}) != 3 {
				t.Error("write failure", tc.op)
			}
		}
	}
}
