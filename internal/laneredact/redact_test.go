package laneredact

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestIsCredentialShaped(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"", false},
		{"short", false},
		{"1.2.3", false},
		{"1.2.3-alpha.1", false},
		{"lodash-es", false},
		{"missing", false},
		{"version_mismatch", false},
		{"deadbeefcafebabe", false},        // 16 lower-case letters, no digit
		{"0123456789012345", false},        // 16 digits, no letter
		{"deadbeef0123456", false},         // 15 chars, lower+digit
		{"deadbeef01234567", true},         // 16 chars, lower+digit
		{"Abcdef", true},                   // 6 chars with upper-case
		{"abcdefA", true},                  // upper-case anywhere
		{"ENOENT", true},                   // 6 upper-case chars
		{"Zq7fakeSECRET0value9", true},     // mixed case + digits
		{"has spaceA", false},              // contains space
		{"abc:Def", false},                 // contains colon (outside class)
		{"npm_fake0123456789abcdef", true}, // 24 lower+digit+underscore
	}
	for _, tc := range cases {
		if got := IsCredentialShaped([]byte(tc.in)); got != tc.want {
			t.Errorf("IsCredentialShaped(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestValueHoldsCredential(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"missing", false},
		{"1.2.3", false},
		{`"missing"}`, false},
		{`"Zq7fakeSECRET0value9"}`, true},
		{`[Zq7fakeSECRET0value9]`, true},
		{`Zq7fakeSECRET0value9|extra`, true},
		{`Zq7fakeSECRET0value9&a=b`, true},
		{`<Zq7fakeSECRET0value9>`, true},
		{`$Zq7fakeSECRET0value9`, true},
		{`(Zq7fakeSECRET0value9)`, true},
		{`Zq7fakeSECRET0value9!`, true},
		{`prefix:deadbeef01234567:suffix`, true},
		{`prefix:short:suffix`, false},
	}
	for _, tc := range cases {
		if got := ValueHoldsCredential([]byte(tc.in)); got != tc.want {
			t.Errorf("ValueHoldsCredential(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestRuleHeaders(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plain header two tokens", "Authorization: Bearer Zq7fakeSECRET0value9", "Authorization: ***"},
		{"proxy header", "Proxy-Authorization: Basic dXNlcjpwYXNz", "Proxy-Authorization: ***"},
		{"custom prefix header", "npm error X-Authorization: Zq7fakeSECRET0value9", "npm error X-Authorization: ***"},
		{"aws header equals", "npm error x-amz-authorization=Zq7fakeSECRET0value9", "npm error x-amz-authorization=***"},
		{"dot-prefixed short value no exception", "the.authorization: hunter2", "the.authorization: ***"},
		{"slash-prefixed short value no exception", "node_modules/authorization: missing", "node_modules/authorization: ***"},
		{"mixed case with space before colon", "My-AUTHORIZATION : secretval secondtok trailing", "My-AUTHORIZATION : *** trailing"},
		{"resume at j after non-separator", "authorization authorization: Zq7value", "authorization authorization: ***"},
		{"break on trailing spaces after colon", "authorization:   ", "authorization:   "},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(Redact([]byte(tc.in))); got != tc.want {
				t.Errorf("Redact(%q)\n got: %q\nwant: %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRuleSchemes(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"uppercase Bearer with credential", "npm error Bearer Zq7fakeSECRET0value9", "npm error Bearer ***"},
		{"uppercase Basic with short word", "Basic lodash", "Basic ***"},
		{"lowercase bearer with credential", "npm error bearer Zq7fakeSECRET0value9", "npm error bearer ***"},
		{"lowercase token with credential", "invalid token Zq7fakeSECRET0value9 supplied", "invalid token *** supplied"},
		{"lowercase basic with package", "npm install basic@1.0.0 lodash-es@4.17.21", "npm install basic@1.0.0 lodash-es@4.17.21"},
		{"lowercase basic bare package list", "npm install basic lodash-es@4.17.21", "npm install basic lodash-es@4.17.21"},
		{"package-shaped prefix before token", "npm install jsonwebtoken express@5.1.0", "npm install jsonwebtoken express@5.1.0"},
		{"underscore prefix before token hides short word", "access_token hunter2", "access_token ***"},
		{"dollar prefix before token hides short word", "$token hunter2", "$token ***"},
		{"chained basic then bearer credential", "basic bearer Zq7fakeSECRET0value9", "basic bearer ***"},
		{"resume at kwEnd when no space after scheme", "basicbearer Zq7fakeSECRET0value9", "basicbearer ***"},
		{"resume at spEnd when short run precedes scheme", "basic token Zq7fakeSECRET0value9", "basic token ***"},
		{"break on trailing spaces after scheme", "bearer   ", "bearer   "},
		{"multiple schemes on one line", "Bearer fakeFirst12345 Basic fakeSecond67890 Token fakeThird24680", "Bearer *** Basic *** Token ***"},
		{"scheme inside settings line runs first", "token: Bearer Zq7fakeSECRET0value9", "token: *** ***"},
		{"package-shaped name before Bearer credential", "my-token: Bearer Zq7fakeSECRET0value9", "my-token: *** ***"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(Redact([]byte(tc.in))); got != tc.want {
				t.Errorf("Redact(%q)\n got: %q\nwant: %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRuleURLUserinfo(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"user and pass", "https://fakeuser:fakepass99@registry.example/@scope/token/-/token-1.0.0.tgz", "https://***@registry.example/@scope/token/-/token-1.0.0.tgz"},
		{"token as user", "https://Zq7fakeSECRET0value9@registry.example/pkg.tgz", "https://***@registry.example/pkg.tgz"},
		{"password that holds an at sign", "https://user:p@ss@w@registry.example/pkg.tgz", "https://***@registry.example/pkg.tgz"},
		{"no userinfo with scoped package", "https://registry.example/@scope/token/-/token-1.0.0.tgz", "https://registry.example/@scope/token/-/token-1.0.0.tgz"},
		{"resume at j-1 on chained scheme separator", "x://y://user:pw@host", "x://y://***@host"},
		{"resume at j+1 after slash into next scheme", "https://host/://user:pw@host2", "https://host/://***@host2"},
		{"break on url without at to eof", "https://registry.example/pkg", "https://registry.example/pkg"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(Redact([]byte(tc.in))); got != tc.want {
				t.Errorf("Redact(%q)\n got: %q\nwant: %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRuleURLQueryAndFragment(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"query string", "https://registry.example.test/pkg?token=Zq7fakeSECRET0value9", "https://registry.example.test/pkg?***"},
		{"fragment", "https://registry.example.test/pkg#frag-secret", "https://registry.example.test/pkg?***"},
		{"backslash in path is not query separator", `https://registry.example.test/a\b?token=Zq7fakeSECRET0value9`, `https://registry.example.test/a\b?***`},
		{"backslash without query stays intact", `https://registry.example.test/a\b/pkg`, `https://registry.example.test/a\b/pkg`},
		{"resume at j+1 after space into next scheme", "x://y ://z?secret=1", "x://y ://z?***"},
		{"break on url without query to eof", "https://registry.example/no-query", "https://registry.example/no-query"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(Redact([]byte(tc.in))); got != tc.want {
				t.Errorf("Redact(%q)\n got: %q\nwant: %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRuleSettings(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"equals always hides short value", "token=hunter2", "token=***"},
		{"package-shaped equals still hides", "my-token=hunter2", "my-token=***"},
		{"npmrc authToken equals", "//registry.example.test/:_authToken=Zq7fakeSECRET0value9", "//registry.example.test/:_authToken=***"},
		{"colon bare key hides short value", "token: hunter2", "token: ***"},
		{"colon snake_case hides short value", "access_token: hunter2", "access_token: ***"},
		{"colon camelCase hides short value", "authToken: hunter2", "authToken: ***"},
		{"colon uppercase keyword hides short value", "my-TOKEN: hunter2", "my-TOKEN: ***"},
		{"colon dollar prefix hides short value", "$token: hunter2", "$token: ***"},
		{"colon dot-slash prefix hides short value", "./token: hunter2", "./token: ***"},
		{"colon leading dot prefix hides short value", ".token: hunter2", ".token: ***"},
		{"colon uppercase letter prefix hides short value", "Atoken: hunter2", "Atoken: ***"},
		{"colon non-ASCII prefix hides short value", "\xc3\xa9token: hunter2", "\xc3\xa9token: ***"},
		{"colon package-shaped hides wrapped credential", `my-token: "Zq7fakeSECRET0value9"}`, "my-token: ***"},
		{"colon package-shaped hides bracketed credential", "authtoken: [Zq7fakeSECRET0value9]", "authtoken: ***"},
		{"colon package-shaped hides pipe credential", "my-token: Zq7fakeSECRET0value9|extra", "my-token: ***"},
		{"colon package-shaped keeps non-credential", "node_modules/jsonwebtoken: missing", "node_modules/jsonwebtoken: missing"},
		{"colon package-shaped hides upper-case word ENOENT", "node_modules/jsonwebtoken: ENOENT", "node_modules/jsonwebtoken: ***"},
		{"colon package-shaped hides 16-char letter+digit", "node_modules/jsonwebtoken: deadbeef01234567", "node_modules/jsonwebtoken: ***"},
		{"colon otp bare hides", "otp: 123456", "otp: ***"},
		{"colon otp inside ordinary word does not match", "desktop: ready", "desktop: ready"},
		{"resume at valStart inspects nested setting in same word", "a-token:b,secret=abc", "a-token:b,secret=***"},
		{"resume at valStart after space inspects next setting", "a-token: token=abc", "a-token: token=***"},
		{"break on trailing spaces after colon", "token:   ", "token:   "},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(Redact([]byte(tc.in))); got != tc.want {
				t.Errorf("Redact(%q)\n got: %q\nwant: %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRuleQuotedKeys(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"json double-quoted token", `npm error {"token":"Zq7fakeSECRET0value9"}`, `npm error {"token":"***"}`},
		{"json double-quoted password", `npm error "password": "hunter2"`, `npm error "password": "***"`},
		{"json numeric otp", `npm error {"otp": 123456}`, `npm error {"otp": ***}`},
		{"single-quoted secret", `{'client_secret': 'hunter2'}`, `{'client_secret': '***'}`},
		{"camelCase quoted key", `{"accessToken": "hunter2"}`, `{"accessToken": "***"}`},
		{"escaped quote inside string value", `{"token": "abc\"def"}`, `{"token": "***"}`},
		{"non-credential quoted package name untouched", `{"jsonwebtoken": "9.0.0", "@scope/token": "1.0.0"}`, `{"jsonwebtoken": "9.0.0", "@scope/token": "1.0.0"}`},
		{"resume at kEnd on other quote", `"x'token': 'hunter2'`, `"x'token': '***'`},
		{"resume at j after spaces before next quoted key", `"foo" "token": "hunter2"`, `"foo" "token": "***"`},
		{"resume at kEnd when closing quote opens next key", `"foo"token": "hunter2"`, `"foo"token": "***"`},
		{"break on unclosed quote to eof", `npm error "unclosed`, `npm error "unclosed`},
		{"break on trailing spaces after closing quote", `"token"   `, `"token"   `},
		{"break on trailing spaces after quoted key colon", `"token":   `, `"token":   `},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(Redact([]byte(tc.in))); got != tc.want {
				t.Errorf("Redact(%q)\n got: %q\nwant: %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRuleCLIOptions(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"npm --_authToken space value", "npm install --_authToken hunter2 left-pad@1.3.0", "npm install --_authToken *** left-pad@1.3.0"},
		{"npm --otp space value", "npm publish --otp 123456", "npm publish --otp ***"},
		{"scoped registry option space value", "npm config set //registry.example.test/:_authToken hunter2", "npm config set //registry.example.test/:_authToken ***"},
		{"bare _authToken space value", "_authToken hunter2", "_authToken ***"},
		{"double-dash --api-key space value", "tool --api-key hunter2 run", "tool --api-key *** run"},
		{"ordinary package name with hyphen untouched", "npm install csrf-token 1.0.0", "npm install csrf-token 1.0.0"},
		{"non-credential flag untouched", "npm install --registry https://registry.npmjs.org", "npm install --registry https://registry.npmjs.org"},
		{"resume at optEnd+1 after non-space delimiter into option", `(--foo"_password hunter2`, `(--foo"_password ***`},
		{"break on option token to eof without space", "(--foo", "(--foo"},
		{"break on trailing spaces after option", "--token   ", "--token   "},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(Redact([]byte(tc.in))); got != tc.want {
				t.Errorf("Redact(%q)\n got: %q\nwant: %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestPoint1PackageNamesPreserved(t *testing.T) {
	pkgs := []string{
		"basic",
		"token",
		"bearer",
		"jsonwebtoken",
		"csrf-token",
		"secret-stack",
		"password-prompt",
		"apikey",
		"@scope/token",
	}
	for _, pkg := range pkgs {
		lines := []string{
			"npm install " + pkg + "@1.2.3 lodash-es@4.17.21",
			"npm install " + pkg + " express@5.1.0",
			"safe: project lane: FINDING: " + pkg + "@1.2.3: high severity advisory",
			"node_modules/" + pkg + ": missing",
			"node_modules/" + pkg + ": version_mismatch",
			"manifest.dependencies." + pkg + ": ^1.2.3",
			"safe: " + pkg + "@1.2.3 carries: socket low score (42/100)",
			"safe: project lane: recorded " + pkg + "@1.2.3 as accepted",
			"safe: project lane: the receipt of " + pkg + "@1.2.3 was revoked: this command's evidence supersedes it",
		}
		for _, line := range lines {
			got := string(Redact([]byte(line)))
			if got != line {
				t.Errorf("package %q mangled:\n  in:  %q\n  out: %q", pkg, line, got)
			}
		}
	}
}

func TestShortValueKeyShapedProperty(t *testing.T) {
	shortVal := "hunter2"
	// Every key-shaped prefix before a keyword + ':' MUST hide even a short lower-case value.
	keyShaped := []string{
		"token: " + shortVal,
		"password: " + shortVal,
		"secret: " + shortVal,
		"apikey: " + shortVal,
		"api_key: " + shortVal,
		"api-key: " + shortVal,
		"otp: " + shortVal,
		"_auth: " + shortVal,
		"_authToken: " + shortVal,
		"_auth_token: " + shortVal,
		"_password: " + shortVal,
		"access_token: " + shortVal,
		"authToken: " + shortVal,
		"my-TOKEN: " + shortVal,
		"--token: " + shortVal,
		"-token: " + shortVal,
		"$token: " + shortVal,
		"%password: " + shortVal,
		"#secret: " + shortVal,
		"./token: " + shortVal,
		".token: " + shortVal,
		"Atoken: " + shortVal,
		"X-Authorization: " + shortVal,
		"the.authorization: " + shortVal,
		"access_token " + shortVal,
		"$token " + shortVal,
		"Bearer " + shortVal,
		"Basic " + shortVal,
		"Token " + shortVal,
	}
	for _, sample := range keyShaped {
		got := string(Redact([]byte(sample)))
		if strings.Contains(got, shortVal) {
			t.Errorf("short value %q leaked for key-shaped %q -> %q", shortVal, sample, got)
		}
	}
}

func TestInvalidUTF8PassthroughAndNoUnicodeCaseFold(t *testing.T) {
	// Invalid UTF-8 bytes outside a redacted value must pass through byte-for-byte.
	rawPrefix := []byte{0xff, 0xfe, ' ', 'p', 'k', 'g', ' '}
	rawSuffix := []byte{' ', 0x80, 0x81, 0xc0, 0xaf}
	in := append(append(append([]byte(nil), rawPrefix...), []byte("token=Zq7fakeSECRET0value9")...), rawSuffix...)
	want := append(append(append([]byte(nil), rawPrefix...), []byte("token=***")...), rawSuffix...)
	got := Redact(in)
	if !bytes.Equal(got, want) {
		t.Errorf("invalid UTF-8 altered:\n got: %x\nwant: %x", got, want)
	}

	// Non-ASCII prefix before keyword + ':' is NOT package-shaped, so it hides even short values,
	// while the invalid bytes themselves remain untouched.
	inNonASCII := []byte{0xff, 't', 'o', 'k', 'e', 'n', ':', ' ', 'h', 'u', 'n', 't', 'e', 'r', '2'}
	wantNonASCII := []byte{0xff, 't', 'o', 'k', 'e', 'n', ':', ' ', '*', '*', '*'}
	if got := Redact(inNonASCII); !bytes.Equal(got, wantNonASCII) {
		t.Errorf("non-ASCII prefix:\n got: %x\nwant: %x", got, wantNonASCII)
	}

	// Kelvin sign U+212A (UTF-8: e2 84 aa) must NOT case-fold to ASCII 'k'.
	kelvin := []byte("to\xe2\x84\xaaen: hunter2")
	if got := Redact(kelvin); !bytes.Equal(got, kelvin) {
		t.Errorf("Kelvin sign matched ASCII 'k':\n got: %x\nwant: %x", got, kelvin)
	}
}

func TestRedactStream(t *testing.T) {
	t.Run("empty input writes nothing", func(t *testing.T) {
		var out bytes.Buffer
		if err := RedactStream(bytes.NewReader(nil), &out); err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if out.Len() != 0 {
			t.Fatalf("got %q, want empty", out.String())
		}
	})

	t.Run("multiple lines and trailing line without newline", func(t *testing.T) {
		in := "token=secret1\n\nnode_modules/jsonwebtoken: missing\nBearer Zq7fakeSECRET0value9"
		want := "token=***\n\nnode_modules/jsonwebtoken: missing\nBearer ***\n"
		var out bytes.Buffer
		if err := RedactStream(strings.NewReader(in), &out); err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if out.String() != want {
			t.Fatalf("got %q, want %q", out.String(), want)
		}
	})

	t.Run("line longer than 64KiB buffer", func(t *testing.T) {
		pad := strings.Repeat("a", 100*1024)
		in := pad + " token=Zq7fakeSECRET0value9 " + pad + "\n"
		want := pad + " token=*** " + pad + "\n"
		var out bytes.Buffer
		if err := RedactStream(strings.NewReader(in), &out); err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if out.String() != want {
			t.Fatalf("long line mismatch (len got=%d want=%d)", out.Len(), len(want))
		}
	})
}

func TestRedactLinearTime(t *testing.T) {
	// Generous per-case bound: linear passes over 4 MiB take milliseconds;
	// quadratic regressions take tens of minutes to hours.
	const bound = 15 * time.Second
	cases := []struct {
		name string
		in   []byte
	}{
		{"headers_no_sep_no_space", []byte(strings.Repeat("authorization", 310000))},
		{"headers_no_sep_with_space", []byte(strings.Repeat("authorization ", 290000))},
		{"headers_with_sep", []byte(strings.Repeat("X-Authorization: abc ", 200000))},
		{"schemes_no_space", []byte("basic " + strings.Repeat("token", 800000))},
		{"schemes_with_space", []byte(strings.Repeat("basic token bearer ", 220000))},
		{"url_userinfo_no_at", []byte(strings.Repeat("://x", 1000000))},
		{"url_userinfo_with_at", []byte(strings.Repeat("://u:p@h ", 450000))},
		{"url_query_no_qm", []byte(strings.Repeat("://x", 1000000) + "y")},
		{"url_query_with_space", []byte(strings.Repeat("https://h.example/p ", 200000))},
		{"settings_nested_pkg_no_space", []byte(strings.Repeat("a-token:", 500000) + "x")},
		{"settings_nested_pkg_with_space", []byte(strings.Repeat("a-token: b-token: ", 220000))},
		{"quoted_keys_no_colon", []byte(strings.Repeat(`"token" `, 500000))},
		{"quoted_keys_tight", []byte(strings.Repeat(`"a"`, 1350000))},
		{"cli_options_open_delim_no_space", []byte(strings.Repeat("(-", 2000000))},
		{"cli_options_with_space", []byte(strings.Repeat("--foo ", 650000))},
		{"mixed_all_rules", []byte(strings.Repeat(`authorization basic ://x a-token:b-token: "q" (- `, 82000))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan []byte, 1)
			start := time.Now()
			go func() {
				done <- Redact(tc.in)
			}()
			select {
			case out := <-done:
				if len(out) == 0 {
					t.Fatalf("unexpected empty output for %d-byte input", len(tc.in))
				}
				t.Logf("%s: %d bytes in %s", tc.name, len(tc.in), time.Since(start).Round(time.Millisecond))
			case <-time.After(bound):
				t.Fatalf("%s: exceeded linear-time bound (%s) on %d-byte line", tc.name, bound, len(tc.in))
			}
		})
	}
}
