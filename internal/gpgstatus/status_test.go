package gpgstatus

import (
	"strings"
	"testing"
)

const (
	primary = "0123456789ABCDEF0123456789ABCDEF01234567"
	subkey  = "ABCD0123456789EFABCD0123456789EFABCD0123456789EFABCD0123456789EF"
	good    = "[GNUPG:] GOODSIG fixture\n"
	valid   = "[GNUPG:] VALIDSIG " + primary + "\n"
	modern  = "[GNUPG:] VALIDSIG " + subkey + " 2026-03-01 1 0 4 0 22 8 00 " + primary + "\n"
	pub     = "pub:u:255:22:\n"
	sub     = "sub:e:255:22:\n"
)

func fpr(key string) string { return "fpr:::::::::" + key + ":\n" }

func TestVerifiedPrimary(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{good + valid, primary},
		{modern + good, primary},
		{good + strings.TrimSuffix(modern, "\n") + " extra", primary},
		{strings.ReplaceAll(good+modern, " ", "\t"), primary},
		{good + "[GNUPG:] VALIDSIG " + subkey + " 1 2 3 4 5 6 7 8\n", subkey},
		{good + "[GNUPG:] VALIDSIG " + strings.ToLower(primary), strings.ToLower(primary)},
		{"[GNUPG:] GOODSIG " + strings.Repeat("x", 160000) + "\xff\n" + valid, primary},
		{"", ""}, {valid, ""}, {good, ""}, {good + valid + valid, ""},
		{good + valid + "[GNUPG:] VALIDSIG\n", ""},
		{good + valid + modern, ""}, {good + "[GNUPG:] VALIDSIG short", ""},
		{good + strings.Replace(modern, primary, "short", 1), ""},
		{good + "noise " + valid, ""}, {good + strings.Replace(valid, " ", "\u00a0", 1), ""},
		{good + strings.Replace(valid, primary, primary+"0", 1), ""},
		{good + strings.Replace(valid, primary, strings.Repeat("Z", 40), 1), ""},
	} {
		for _, release := range []bool{false, true} {
			if got := VerifiedPrimary(tc.raw, release); got != tc.want {
				t.Errorf("release=%t input %.100q: got %q want %q", release, tc.raw, got, tc.want)
			}
		}
	}
}

func TestSignatureStatuses(t *testing.T) {
	for _, token := range []string{"REVKEYSIG", "EXPKEYSIG", "EXPSIG", "KEYEXPIRED", "KEYREVOKED", "BADSIG", "ERRSIG", "TRUST_UNDEFINED"} {
		status := "[GNUPG:] " + token + " extra\n"
		for _, raw := range []string{status + good + modern, good + status + modern, good + modern + status} {
			for _, release := range []bool{true, false} {
				want := primary
				switch token {
				case "REVKEYSIG", "EXPKEYSIG", "EXPSIG":
					want = ""
				case "KEYEXPIRED", "KEYREVOKED", "BADSIG", "ERRSIG":
					if release {
						want = ""
					}
				}
				if got := VerifiedPrimary(raw, release); got != want {
					t.Errorf("%s release=%t got %q", token, release, got)
				}
			}
		}
	}
}

func TestExportedPrimary(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{pub + fpr(primary) + sub + fpr(subkey), primary},
		{"pub:-:\nuid:::::::::abc:\n" + fpr(subkey), subkey},
		{"pub:r:\n" + fpr(primary), ""}, {"pub:e:\n" + fpr(primary), ""},
		{fpr(primary), ""}, {sub + fpr(subkey), ""}, {pub + sub + fpr(subkey), ""},
		{pub + fpr(primary) + pub + fpr(subkey), ""}, {pub + fpr(primary) + pub, ""},
		{pub + fpr("abc"), ""}, {pub + "fpr:\n", ""}, {"pub\n" + fpr(primary), ""},
	} {
		if got := ExportedPrimary(tc.raw); got != tc.want {
			t.Errorf("%.120q got %q", tc.raw, got)
		}
	}
}

func TestSubkeyPrimary(t *testing.T) {
	keys := pub + fpr(primary) + sub + fpr(subkey)
	for _, tc := range []struct{ raw, want string }{
		{keys, primary}, {pub + fpr(subkey), ""}, {pub + sub + fpr(subkey), ""},
		{pub + fpr(primary) + pub + sub + fpr(subkey), ""},
		{keys + pub + fpr(subkey), primary},
		{pub + fpr("short") + sub + fpr(subkey), ""},
		{pub + fpr(subkey) + sub + fpr(primary) + keys, primary},
	} {
		if got := SubkeyPrimary(tc.raw, subkey); got != tc.want {
			t.Errorf("%.120q got %q", tc.raw, got)
		}
	}
	if SubkeyPrimary(keys, strings.ToLower(subkey)) != "" || SubkeyPrimary(keys, "") != "" {
		t.Fatal("inexact subkey")
	}
}
