package releasetag

import (
	"strings"
	"testing"
)

func TestNewest(t *testing.T) {
	huge := strings.Repeat("9", 160000)
	for _, tc := range []struct{ installed, refs, want string }{
		{"1.2.3", "", ""},
		{"1.2.3", "v1.2.3\nv1.0.0\nv0.99.99\n", ""},
		{"0.0.0", "v0.0.1", "v0.0.1"},
		{"1.2.3", "v1.3.0\nv1.2.999\nv1.10.0\nv1.9.9\nv1.10.0\n", "v1.10.0"},
		{"1.2.3", "v2.0.0\nv1.3.1\nv1.99.9", "v2.0.0"},
		{"1.2.3", "v1.2.11\nv1.2.9\n", "v1.2.11"},
		{"1.2.3", "2.0.0\nv01.0.0\nv2.00.0\nv2.0.01\nv2.3\nv2.0.0-rc.1\nv3.0.0+build\nv4.0.0\r\nv5.0.0 \n v6.0.0\nv7.0.0/\xff\n", ""},
		{"1.2.3", "v2.0.0\nv18446744073709551616.0.0\n", "v18446744073709551616.0.0"},
		{"1.2.9007199254740992", "v1.2.9007199254740993", "v1.2.9007199254740993"},
		{"1.2.3", "v1." + huge + ".0\nv1.9.0", "v1." + huge + ".0"},
	} {
		got, ok := Newest(tc.installed, tc.refs)
		if !ok || got != tc.want {
			t.Errorf("%s %.80q: got %.80q %t, want %.80q", tc.installed, tc.refs, got, ok, tc.want)
		}
	}
	for _, base := range []string{"1", "01.2.3", "v1.2.3", "1.2.3-rc", "1.2.3\n"} {
		if _, ok := Newest(base, "v2.0.0\n"); ok {
			t.Errorf("accepted base %q", base)
		}
	}
	if _, ok := Newest("1.2.3", "v2.0.0\n\x00"); ok {
		t.Error("accepted a NUL in ref output")
	}
}

func TestSignatureLine(t *testing.T) {
	const tag = "v2.0.0"
	const begin = "-----BEGIN PGP SIGNATURE-----\n"
	const end = "-----END PGP SIGNATURE-----"
	const sig = begin + "\nabc\n" + end
	for _, size := range []int{40, 64} {
		commit := strings.Repeat("b", size)
		h := "object " + commit + "\ntype commit\ntag " + tag + "\n"
		for _, tc := range []struct {
			raw  string
			want int
		}{
			{h + "\n" + sig, 5},
			{h + "tagger example\n\n" + strings.Repeat("a", 160000) + "\xff\r\n" + sig + "\n", 7},
			{h + "\nmessage\n" + sig + "\n\n", 6},
			{h + "\n" + sig + "\n" + sig, 5},
			{"", 0}, {h + "\n", 0}, {h + sig, 0}, {h + "\n" + begin, 0},
			{h + "\n" + end + "\n" + begin, 0}, {h + "\n " + sig, 0},
			{h + "\n" + sig + "\r\n", 0}, {h + "\n\x00\n" + sig, 0},
			{h + "\ntag " + tag + "\n" + sig, 0}, {h + "type commit\n\n" + sig, 0},
			{h + "object " + commit + "\n\n" + sig, 0},
			{strings.Replace(h, "commit", "tag", 1) + "\n" + sig, 0},
			{strings.Replace(h, tag, tag+"-real", 1) + "\n" + sig, 0},
			{strings.Replace(h, commit, strings.Repeat("a", size), 1) + "\n" + sig, 0},
			{"\n" + h + "\n" + sig, 0},
		} {
			if got := SignatureLine(tag, commit, tc.raw); got != tc.want {
				t.Errorf("%.140q: got line %d, want %d", tc.raw, got, tc.want)
			}
		}
	}
	for _, id := range []string{"", strings.Repeat("b", 41), strings.Repeat("z", 40)} {
		if SignatureLine(tag, id, "object "+id+"\ntype commit\ntag "+tag+"\n\n"+sig) != 0 {
			t.Error("accepted invalid object name")
		}
	}
}
