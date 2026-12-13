package main

import (
	"os"
	"testing"
)

func TestSSHSettings(t *testing.T) {
	for _, tc := range []struct {
		input  string
		valid  bool
		socket string
	}{
		{"", false, ""}, {"relative\x00\x00", false, ""}, {"/home\x00", false, ""}, {"/home\x00s\x00extra", false, ""},
		{"/home\x00\x00", true, ""}, {"/home\x00/test socket\n\x00", true, "/test socket\n"},
	} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.WriteString(tc.input); err != nil {
			t.Fatal(err)
		}
		w.Close()
		s, ok := readSSHSettings(r)
		if ok != tc.valid || ok && (s.Home != "/home" || s.Socket != tc.socket) {
			t.Fatal("wrong settings frame result")
		}
		if _, err := r.Stat(); err == nil {
			t.Fatal("pipe left open")
		}
	}
	file, err := os.CreateTemp(t.TempDir(), "regular")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := readSSHSettings(file); ok {
		t.Fatal("accepted regular file")
	}
}
