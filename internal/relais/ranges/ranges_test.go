package ranges

import (
	"strings"
	"testing"
)

func TestStable(t *testing.T) {
	for _, c := range []struct {
		eco, version string
		want         bool
	}{
		{"composer", "1", true},
		{"composer", "v7.4", true},
		{"composer", "1.2.3.4", true},
		{"composer", "0.0.0", true},
		{"composer", "99999.0", true},
		{"composer", "1.0.999999999999999999", true},
		{"composer", "1.0.1000000000000000000", false},
		{"composer", "100000.0", false}, // a date or an error for Composer
		{"composer", "1.2.3.4.5", false},
		{"composer", "V1.2", false},
		{"composer", "vv1.2", false},
		{"composer", "1.02", false},
		{"composer", "1.2.*", false},
		{"composer", "1.2.3-RC1", false},
		{"composer", "1.2.3-p1", false},
		{"composer", "1.2.x-dev", false},
		{"composer", "dev-main", false},
		{"composer", "1.2.3+build", false},
		{"composer", "1.2.3@stable", false},
		{"composer", " 1.2.3", false},
		{"composer", "1.2.3\n", false},
		{"composer", "1..2", false},
		{"composer", "1.2.", false},
		{"composer", "", false},
		{"composer", "v", false},
		{"npm", "1.2.3", true},
		{"npm", "0.0.9007199254740991", true},
		{"npm", "0.0.9007199254740992", false},
		{"npm", "0.0.99999999999999999999999", false},
		{"npm", "1.2", false},
		{"npm", "1.2.3.4", false},
		{"npm", "v1.2.3", false},
		{"npm", "1.2.3-beta.1", false},
		{"npm", "1.2.3+build", false},
		{"npm", "01.2.3", false},
		{"npm", "1.2.x", false},
		{"npm", "latest", false},
		{"", "1.2.3", false},
		{"php", "1.2.3", false},
		{"NPM", "1.2.3", false},
	} {
		if got := Stable(c.eco, c.version); got != c.want {
			t.Errorf("Stable(%q, %q) = %v, want %v", c.eco, c.version, got, c.want)
		}
	}
}

func TestMatch(t *testing.T) {
	for _, c := range []struct {
		eco, expression string
		in, out         string // versions separated by spaces
	}{
		// Exact versions. A partial version is exact only for Composer.
		{"composer", "1.2", "1.2 v1.2.0 1.2.0.0", "1.2.1 1.2.0.1"},
		{"composer", "v1.2.3", "1.2.3 v1.2.3.0", "1.2.4"},
		{"composer", "==1.2.3", "1.2.3", "1.2.4"},
		{"npm", "1.2.3", "1.2.3", "1.2.2 1.2.4"},
		{"npm", "= 1.2.3", "1.2.3", "1.2.4"},
		{"npm", "1.2", "1.2.0 1.2.99", "1.1.9 1.3.0"},
		{"npm", "=1", "1.0.0 1.9.9", "0.9.9 2.0.0"},

		// Caret.
		{"composer", "^7", "7.0 7.99.1", "6.9 8.0 8.0.0.0"},
		{"composer", "^v7.1", "7.1", "7.0.9"},
		{"composer", "^0.2.3", "0.2.3 0.2.99", "0.2.2 0.3.0 1.0"},
		{"composer", "^0.0.3", "0.0.3 0.0.3.9", "0.0.4"},
		{"composer", "^0.0.0.5", "0.0.0.5 0.0.0.9", "0.0.0.4 0.0.1"},
		{"composer", "^0.0", "0.0.9", "0.1"},
		{"composer", "^0", "0.9", "1.0"},
		{"composer", "^1.2.3.4", "1.2.3.4 1.9", "1.2.3.3 2.0"},
		{"npm", "^1.2.3", "1.2.3 1.99.0", "1.2.2 2.0.0"},
		{"npm", "^0.2.3", "0.2.3 0.2.99", "0.2.2 0.3.0"},
		{"npm", "^0.0.3", "0.0.3", "0.0.2 0.0.4"},
		{"npm", "^0.0.0", "0.0.0", "0.0.1"},
		{"npm", "^0.0", "0.0.9", "0.1.0"},
		{"npm", "^0.x", "0.9.0", "1.0.0"},
		{"npm", "^1.2.x", "1.2.0 1.9.0", "1.1.9 2.0.0"},

		// Tilde differs when two numbers are given.
		{"composer", "~1", "1.0 1.9", "0.9 2.0"},
		{"composer", "~1.2", "1.2 1.9", "1.1.9 2.0"},
		{"composer", "~0.3", "0.3 0.9", "1.0"},
		{"composer", "~1.2.3", "1.2.3 1.2.9", "1.2.2 1.3"},
		{"composer", "~1.2.3.4", "1.2.3.4 1.2.3.9", "1.2.3.3 1.2.4"},
		{"npm", "~1", "1.0.0 1.9.0", "2.0.0"},
		{"npm", "~1.2", "1.2.0 1.2.9", "1.1.9 1.3.0 1.9.0"},
		{"npm", "~1.2.3", "1.2.3 1.2.9", "1.2.2 1.3.0"},
		{"npm", "~0.0.3", "0.0.3 0.0.9", "0.1.0"},

		// Comparators. npm reads a partial bound as a whole range.
		{"composer", ">1.2", "1.2.0.1 1.2.1", "1.2"},
		{"composer", "<=1.2", "1.2.0.0", "1.2.0.1 1.2.1"},
		{"npm", ">1.2", "1.3.0", "1.2.0 1.2.9"},
		{"npm", ">1", "2.0.0", "1.9.9"},
		{"npm", "<=1.2", "1.2.9", "1.3.0"},
		{"npm", "<=1.x", "1.9.9", "2.0.0"},
		{"npm", ">=1.2 <2", "1.2.0 1.9.9", "1.1.9 2.0.0"},
		{"npm", ">1.2.3", "1.2.4", "1.2.3"},
		{"npm", "<=1.2.3", "1.2.3", "1.2.4"},
		{"npm", ">= 1.2.3   < 1.5.0", "1.4.9", "1.5.0"},
		{"npm", "<0", "", "0.0.0"},
		{"composer", ">=1.0 <2.0", "1.0 1.9.9.9", "0.9 2.0"},
		{"composer", ">=1.0,<2.0", "1.0", "2.0"},
		{"composer", ">= 1.0 , < 2.0", "1.0", "2.0"},
		{"composer", "^1.2, 1.3.*", "1.3.5", "1.2.0 1.4"},
		{"composer", ">2.0 <1.0", "", "0.9 1.5 3.0"},

		// Unions bind less than conjunctions.
		{"composer", "^6.4|^7.0", "6.4 7.3", "6.3 8.0"},
		{"composer", "^6.4 || ^7.0", "6.4 7.3", "6.3 8.0"},
		{"composer", ">=1.0 <1.1 || >=1.2", "1.0.5 1.2", "1.1"},
		{"npm", "1.2.7 || >=1.2.9 <2.0.0", "1.2.7 1.2.9 1.4.6", "1.2.8 2.0.0"},
		{"npm", "^16||^17||^18", "16.0.0 18.3.1", "15.0.0 19.0.0"},

		// Wildcards.
		{"composer", "1.2.*", "1.2 1.2.9.9", "1.1.9 1.3"},
		{"composer", "1.*.*", "1.0 1.9", "2.0"},
		{"composer", "0.*", "0.0 0.9", "1.0"},
		{"composer", "1.2.3.*", "1.2.3.9", "1.2.4"},
		{"composer", "*", "0.0 99.0", ""},
		{"npm", "1.x", "1.0.0", "0.9.9 2.0.0"},
		{"npm", "1.2.X", "1.2.9", "1.3.0"},
		{"npm", "1.*.*", "1.9.9", "2.0.0"},
		{"npm", "*", "0.0.0 99.0.0", ""},
		{"npm", "x", "1.0.0", ""},

		// Numbers compare as numbers, and large ones stay exact.
		{"npm", ">=1.9.0", "1.10.0", "1.8.10"},
		{"npm", ">9007199254740990.0.0", "9007199254740991.0.0", "9007199254740990.0.0"},
		{"composer", ">1.0.999999999999999998", "1.0.999999999999999999", "1.0.999999999999999998"},
		{"composer", "1.999999999999999999.*", "1.999999999999999999.1", "2.0"},
		{"composer", "^99999", "99999.1", "99998.0"},
	} {
		for versions, want := range map[string]bool{c.in: true, c.out: false} {
			for version := range strings.FieldsSeq(versions) {
				matches, understood := Match(c.eco, c.expression, version)
				if matches != want || !understood {
					t.Errorf("Match(%q, %q, %q) = %v, %v, want %v, true", c.eco, c.expression, version, matches, understood, want)
				}
			}
		}
	}
}

func TestMatchNotUnderstood(t *testing.T) {
	shared := []string{
		"", " ", "|", "||", "^1.0.0 ||", "|| ^1.0.0", "^1.0.0 ||| ^2.0.0", "^1.0.0 || || ^2.0.0",
		// An unsupported arm spoils the union even when another one matches.
		"^1.0.0 || dev-main", "dev-main || ^1.0.0", "* || 1.0.0-beta",
		"^", "~", ">=", "^ 1.0.0", "~ 1.0.0", "> =1.0.0", ">=>1.0.0", "=>1.0.0", "===1.0.0",
		"~>1.0", "^~1.0.0", "!=1.0.0", "<>1.0.0", "!1.0.0", ">=1.0.0<2.0.0", ">=1.0.0 <", ">=1.0.0 and <2.0.0",
		"1.0.0 - 2.0.0", "1.0 -2.0", "(^1.0.0)",
		"^1.0.0-beta", ">=1.0.0-0", "1.0.0-RC1", "^1.0.0@beta", "@stable", "1.0.0+build", "1.0.0#abc",
		"dev-main", "1.x-dev", "1.0.0 as 1.1.0", "latest", "next",
		"npm:foo@1.0.0", "file:../a", "workspace:*", "https://example.com/a.tgz", "owner/repo", "git+ssh://x",
		"^01.0.0", "^1.00.0", "1.*.0", "*.1", "x.x", "^*", ">*", "=*", ">=x", "1..0", ".1", "1.", "-1", "1.0.0.0.0", "1.xx",
		"1.0.0\n", "1.0.0\t<2.0.0", "1.0.0\x00", "^1.0.0\u00a0", "^１.0.0", "\xff",
		"^1.0.9999999999999999999999999999",
		strings.Repeat(" ", maxExpression) + "*",
	}
	for eco, own := range map[string][]string{
		"composer": {
			"^1.0,", ",^1.0", "^1.0,,<1.5", ">=,1.0", "^1.*", ">=1.*", "=1.*", "~1.x", "1.2.3.4.*",
			"^100000", "20240101", "V1.0", "^1.0 || ^V2",
		},
		"npm": {
			"^1.0.0 | ^2.0.0", ">=1.0.0, <2.0.0", "==1.0.0", "v1.0.0", "^v1.0.0", "1.0.0.0", "1.2.3.x",
			"^9007199254740992.0.0",
			// npm refuses these, for their upper bound is above its limit.
			"^9007199254740991.0.0", ">9007199254740991", "1.0.0 || ~1.9007199254740991",
		},
	} {
		for _, expression := range append(own, shared...) {
			if matches, understood := Match(eco, expression, "1.0.0"); matches || understood {
				t.Errorf("Match(%q, %q) = %v, %v, want false, false", eco, expression, matches, understood)
			}
		}
		for _, version := range []string{"", "1.0.0-beta", "dev-main", "1.0.0 ", "^1.0.0"} {
			if matches, understood := Match(eco, "*", version); matches || understood {
				t.Errorf("Match(%q, *, %q) = %v, %v, want false, false", eco, version, matches, understood)
			}
		}
	}
	if matches, understood := Match("pypi", "*", "1.0.0"); matches || understood {
		t.Error("an unknown ecosystem was understood")
	}
}

func TestPin(t *testing.T) {
	for _, c := range []struct{ eco, expression, want string }{
		{"composer", "1.2.3", "1.2.3"},
		{"composer", "=v1.2", "v1.2"},
		{"composer", "== 1.2.3.4", "1.2.3.4"},
		{"npm", " 1.2.3 ", "1.2.3"},
		{"npm", "=1.2.3", "1.2.3"},
		{"npm", "==1.2.3", ""},
		{"npm", "1.2", ""},
		{"npm", "v1.2.3", ""},
		{"npm", "1.2.3-beta.1", ""},
		{"composer", "1.2.*", ""},
		{"composer", "1.2.3@stable", ""},
		{"composer", "dev-main", ""},
		{"composer", "1.2.3|1.2.3", ""},
		{"composer", "1.2.3,1.2.3", ""},
		{"npm", "1.2.3 || 1.2.3", ""},
		{"npm", "1.2.3 1.2.3", ""},
		{"npm", "^1.2.3", ""},
		{"npm", "~1.2.3", ""},
		{"npm", ">=1.2.3", ""},
		{"npm", "<=1.2.3", ""},
		{"npm", "*", ""},
		{"npm", "", ""},
		{"", "1.2.3", ""},
	} {
		if got, ok := Pin(c.eco, c.expression); got != c.want || ok != (c.want != "") {
			t.Errorf("Pin(%q, %q) = %q, %v, want %q", c.eco, c.expression, got, ok, c.want)
		}
	}
}

func FuzzMatch(f *testing.F) {
	f.Add("^1.2 || ~0.3.*", "1.2.3")
	f.Add(">= 1, <2|=v3", "v3")
	f.Fuzz(func(t *testing.T, expression, version string) {
		for _, eco := range []string{"composer", "npm"} {
			matches, understood := Match(eco, expression, version)
			if matches && !understood || understood && !Stable(eco, version) {
				t.Fatalf("Match(%q, %q, %q) = %v, %v", eco, expression, version, matches, understood)
			}
			if exact, ok := Pin(eco, expression); ok {
				if matches, understood := Match(eco, expression, exact); !matches || !understood {
					t.Fatalf("Pin(%q, %q) = %q, which it does not match", eco, expression, exact)
				}
			}
		}
	})
}
