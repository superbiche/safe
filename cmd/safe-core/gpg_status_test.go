package main

import (
	"io"
	"strings"
	"testing"
)

func TestGPGStatus(t *testing.T) {
	key := strings.Repeat("A", 40)
	sub := strings.Repeat("B", 64)
	list := "pub:u:\nfpr:::::::::" + key + ":\nsub:-:\nfpr:::::::::" + sub + ":\n"
	status := "[GNUPG:] GOODSIG signer\n[GNUPG:] VALIDSIG " + key + "\n[GNUPG:] KEYEXPIRED 0\n"
	for _, tc := range []struct{ mode, want, raw, result string }{
		{"follow", "", status, key}, {"release", "", status, ""}, {"export", "", list, key},
		{"subkey", sub, list, key}, {"subkey", key, list, ""}, {"follow", "", "", ""},
	} {
		frame := tc.want + "\x00" + tc.raw + "\x00end\x00"
		var out strings.Builder
		if rc := gpgStatus([]string{tc.mode}, strings.NewReader(frame), &out); rc != 0 ||
			out.String() != "gpg-status\x00"+tc.mode+"\x00"+tc.result+"\x00end\x00" {
			t.Errorf("%s rc=%d %q", tc.mode, rc, out.String())
		}
		if rc := gpgStatus([]string{tc.mode}, strings.NewReader(frame), brokenGPGWriter{}); rc != 3 {
			t.Error("write failure", rc)
		}
	}
	for _, tc := range []struct {
		args []string
		raw  string
		rc   int
	}{
		{nil, "", 2}, {[]string{"other"}, "", 2}, {[]string{"export"}, "", 3},
		{[]string{"subkey"}, "\x00" + list + "\x00end\x00", 3},
		{[]string{"release"}, "x\x00" + status + "\x00end\x00", 3},
		{[]string{"follow"}, "\x00" + status + "\x00end", 3},
		{[]string{"follow"}, "\x00" + status + "\x00more\x00end\x00", 3},
	} {
		var out strings.Builder
		if rc := gpgStatus(tc.args, strings.NewReader(tc.raw), &out); rc != tc.rc || out.Len() != 0 {
			t.Errorf("got %d %q", rc, out.String())
		}
	}
}

type brokenGPGWriter struct{}

func (brokenGPGWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
