// Package laneredact redacts credential-shaped text from uncontrolled project-lane
// diagnostics (child output, caller arguments, project files) without mangling
// ordinary npm package names and versions.
//
// All matching operates strictly on raw bytes using ASCII character classes so
// invalid UTF-8 passes through unchanged outside redacted values and Unicode
// case folding (such as Kelvin sign matching 'k') cannot occur.
package laneredact

import (
	"bufio"
	"bytes"
	"io"
)

// Redact applies the lane's credential redaction rules to a single record (one
// line, without trailing newline). Rule order preserves the origin/main
// reference order for the five core rules (headers, scheme words, URL userinfo,
// URL query/fragment, key=value / key: value settings), followed by the two
// strictly additive rules (quoted JSON/object keys and CLI option forms) so
// they can never interfere with or weaken the reference rules.
func Redact(line []byte) []byte {
	if len(line) == 0 {
		return nil
	}
	b := append([]byte(nil), line...)
	b = redactHeaders(b)
	b = redactSchemes(b)
	b = redactURLUserinfo(b)
	b = redactURLQuery(b)
	b = redactSettings(b)
	b = redactQuotedKeys(b)
	b = redactCLIOptions(b)
	return b
}

// RedactStream reads newline-delimited records from r and writes each cleaned
// record followed by a single '\n' to w. A trailing record without a newline is
// treated as a record. Empty input writes nothing.
func RedactStream(r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 64*1024)
	bw := bufio.NewWriterSize(w, 64*1024)
	for {
		chunk, err := br.ReadBytes('\n')
		if err != nil && err != io.EOF {
			return err
		}
		if len(chunk) == 0 && err == io.EOF {
			break
		}
		if len(chunk) > 0 && chunk[len(chunk)-1] == '\n' {
			chunk = chunk[:len(chunk)-1]
		}
		cleaned := Redact(chunk)
		if _, werr := bw.Write(cleaned); werr != nil {
			return werr
		}
		if werr := bw.WriteByte('\n'); werr != nil {
			return werr
		}
		if err == io.EOF {
			break
		}
	}
	return bw.Flush()
}

// --- ASCII byte predicates -------------------------------------------------

func isASCIISpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f'
}

func isASCIILower(b byte) bool   { return b >= 'a' && b <= 'z' }
func isASCIIUpper(b byte) bool   { return b >= 'A' && b <= 'Z' }
func isASCIIDigit(b byte) bool   { return b >= '0' && b <= '9' }
func isASCIIAlpha(b byte) bool   { return isASCIILower(b) || isASCIIUpper(b) }
func isASCIIAlnum(b byte) bool   { return isASCIIAlpha(b) || isASCIIDigit(b) }
func isLowerOrDigit(b byte) bool { return isASCIILower(b) || isASCIIDigit(b) }

func toLowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func isTokenClass(b byte) bool {
	return isASCIIAlnum(b) || b == '.' || b == '_' || b == '~' || b == '+' || b == '/' || b == '=' || b == '-'
}

func isAllLowerASCII(b []byte) bool {
	for _, c := range b {
		if isASCIIUpper(c) {
			return false
		}
	}
	return true
}

func equalFoldASCII(a []byte, lower string) bool {
	if len(a) != len(lower) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if toLowerASCII(a[i]) != lower[i] {
			return false
		}
	}
	return true
}

func hasPrefixFoldASCII(s []byte, lower string) bool {
	return len(s) >= len(lower) && equalFoldASCII(s[:len(lower)], lower)
}

func hasSuffixFoldASCII(s []byte, lower string) bool {
	return len(s) >= len(lower) && equalFoldASCII(s[len(s)-len(lower):], lower)
}

func isOpeningDelim(b byte) bool {
	return b == '(' || b == '[' || b == '{' || b == '"' || b == '\'' || b == ',' || b == ';'
}

// --- Shared definitions: credential-shaped value & package-shaped name -----

// IsCredentialShaped reports whether run is at least 6 bytes of
// [A-Za-z0-9._~+/=-] with either an ASCII upper-case letter anywhere in it, or
// at least 16 bytes containing both an ASCII letter and an ASCII digit.
func IsCredentialShaped(run []byte) bool {
	if len(run) < 6 {
		return false
	}
	hasUpper, hasLetter, hasDigit := false, false, false
	for _, c := range run {
		if !isTokenClass(c) {
			return false
		}
		if isASCIIUpper(c) {
			hasUpper = true
			hasLetter = true
		} else if isASCIILower(c) {
			hasLetter = true
		} else if isASCIIDigit(c) {
			hasDigit = true
		}
	}
	if hasUpper {
		return true
	}
	return len(run) >= 16 && hasLetter && hasDigit
}

// ValueHoldsCredential reports whether any maximal [A-Za-z0-9._~+/=-] run
// inside val is credential-shaped.
func ValueHoldsCredential(val []byte) bool {
	for i := 0; i < len(val); {
		if !isTokenClass(val[i]) {
			i++
			continue
		}
		j := i + 1
		for j < len(val) && isTokenClass(val[j]) {
			j++
		}
		if IsCredentialShaped(val[i:j]) {
			return true
		}
		i = j
	}
	return false
}

// isPackageShapedPrefix reports whether the bytes immediately preceding pos in s
// form a package-shaped prefix: a lower-case ASCII letter or digit at pos-1, or
// one of '-', '.', '/' at pos-1 preceded by a lower-case ASCII letter or digit
// at pos-2. Everything else (start of text, whitespace, '_', upper-case letter,
// non-ASCII byte, '--', './', '$', etc.) is key-shaped.
func isPackageShapedPrefix(s []byte, pos int) bool {
	if pos <= 0 {
		return false
	}
	prev := s[pos-1]
	if isLowerOrDigit(prev) {
		return true
	}
	if (prev == '-' || prev == '.' || prev == '/') && pos >= 2 && isLowerOrDigit(s[pos-2]) {
		return true
	}
	return false
}

func isPackageShapedName(s []byte, kwStart int, kw []byte) bool {
	if len(kw) == 0 || kw[0] == '_' {
		return false
	}
	return isAllLowerASCII(kw) && isPackageShapedPrefix(s, kwStart)
}

// --- Rule 1: Authorization headers (any prefix, any case, no exception) ----

var authWord = "authorization"

func redactHeaders(s []byte) []byte {
	var out []byte
	copied := 0
	for i := 0; i+len(authWord) <= len(s); {
		if !hasPrefixFoldASCII(s[i:], authWord) {
			i++
			continue
		}
		endWord := i + len(authWord)
		j := endWord
		for j < len(s) && isASCIISpace(s[j]) {
			j++
		}
		if j >= len(s) || (s[j] != ':' && s[j] != '=') {
			// Neither "authorization" nor the spaces after it can contain another
			// "authorization" start; resume directly at j.
			i = j
			continue
		}
		sepEnd := j + 1
		for sepEnd < len(s) && isASCIISpace(s[sepEnd]) {
			sepEnd++
		}
		if sepEnd >= len(s) {
			break
		}
		// Match one non-space token, plus an optional second non-space token
		// (matching the reference's `[^[:space:]]+([[:space:]]+[^[:space:]]+)?`).
		valEnd := sepEnd
		for valEnd < len(s) && !isASCIISpace(s[valEnd]) {
			valEnd++
		}
		if valEnd == sepEnd {
			i++
			continue
		}
		sp2 := valEnd
		for sp2 < len(s) && isASCIISpace(s[sp2]) {
			sp2++
		}
		if sp2 > valEnd && sp2 < len(s) {
			valEnd = sp2
			for valEnd < len(s) && !isASCIISpace(s[valEnd]) {
				valEnd++
			}
		}
		out = append(out, s[copied:sepEnd]...)
		out = append(out, "***"...)
		copied = valEnd
		i = valEnd
	}
	if copied == 0 {
		return s
	}
	return append(out, s[copied:]...)
}

// --- Rule 2: Scheme words followed by whitespace ---------------------------

var schemeWords = []string{"bearer", "basic", "token"}

func redactSchemes(s []byte) []byte {
	var out []byte
	copied := 0
	for i := 0; i < len(s); {
		matched := 0
		for _, w := range schemeWords {
			if hasPrefixFoldASCII(s[i:], w) {
				matched = len(w)
				break
			}
		}
		if matched == 0 {
			i++
			continue
		}
		kwEnd := i + matched
		spEnd := kwEnd
		for spEnd < len(s) && isASCIISpace(s[spEnd]) {
			spEnd++
		}
		if spEnd == kwEnd {
			// None of bearer/basic/token overlaps another; advance past kw.
			i = kwEnd
			continue
		}
		if spEnd >= len(s) {
			break
		}
		runEnd := spEnd
		for runEnd < len(s) && isTokenClass(s[runEnd]) {
			runEnd++
		}
		if runEnd-spEnd < 6 {
			// Skip kw and spaces; s[spEnd:] may still start a scheme word.
			i = spEnd
			continue
		}
		kw := s[i:kwEnd]
		run := s[spEnd:runEnd]
		// Hide the run unless: not credential-shaped AND keyword is all lower
		// case AND preceded by start, whitespace, opening delimiter, or a
		// package-shaped prefix.
		skip := !IsCredentialShaped(run) &&
			isAllLowerASCII(kw) &&
			(i == 0 ||
				isASCIISpace(s[i-1]) ||
				isOpeningDelim(s[i-1]) ||
				isPackageShapedPrefix(s, i))
		if skip {
			// Advance past kw and spaces so `basic bearer <V>` still inspects `bearer`.
			i = spEnd
			continue
		}
		out = append(out, s[copied:spEnd]...)
		out = append(out, "***"...)
		copied = runEnd
		i = runEnd
	}
	if copied == 0 {
		return s
	}
	return append(out, s[copied:]...)
}

// --- Rule 3: URL userinfo --------------------------------------------------

var schemeSep = []byte("://")

func redactURLUserinfo(s []byte) []byte {
	var out []byte
	copied := 0
	for i := 0; i+3 <= len(s); {
		idx := bytes.Index(s[i:], schemeSep)
		if idx < 0 {
			break
		}
		pos := i + idx
		after := pos + 3
		j, at := after, -1
		for j < len(s) && s[j] != '/' && !isASCIISpace(s[j]) {
			if s[j] == '@' {
				at = j // a password can hold one: the last ends the userinfo
			}
			j++
		}
		if at >= 0 {
			out = append(out, s[copied:after]...)
			out = append(out, "***@"...)
			copied = at + 1
		}
		if j < len(s) && s[j] == '/' && j > after && s[j-1] == ':' {
			// s[after:j] holds no '/'; only a trailing ':' right before '/' can start "://".
			i = j - 1
		} else if j < len(s) {
			i = j + 1
		} else {
			break
		}
	}
	if copied == 0 {
		return s
	}
	return append(out, s[copied:]...)
}

// --- Rule 4: URL query string and fragment (no backslash bug) --------------

func redactURLQuery(s []byte) []byte {
	var out []byte
	copied := 0
	for i := 0; i+3 <= len(s); {
		idx := bytes.Index(s[i:], schemeSep)
		if idx < 0 {
			break
		}
		pos := i + idx
		after := pos + 3
		j := after
		for j < len(s) && !isASCIISpace(s[j]) && s[j] != '?' && s[j] != '#' {
			j++
		}
		if j < len(s) && (s[j] == '?' || s[j] == '#') {
			end := j + 1
			for end < len(s) && !isASCIISpace(s[end]) {
				end++
			}
			out = append(out, s[copied:j]...)
			out = append(out, "?***"...)
			copied = end
			i = end
		} else if j < len(s) {
			// The entire non-space run s[after:j] has no '?' or '#'; no later "://"
			// in this run can reach one either, so skip past the space at j.
			i = j + 1
		} else {
			break
		}
	}
	if copied == 0 {
		return s
	}
	return append(out, s[copied:]...)
}

// --- Rule 5: Settings with '=' or ':' --------------------------------------

// Ordered longest-first for overlapping prefixes (_auth_token / _authToken before _auth).
var settingKeywords = []string{
	"_auth_token",
	"_authtoken",
	"_password",
	"_auth",
	"password",
	"api_key",
	"api-key",
	"apikey",
	"secret",
	"token",
	"otp",
}

func redactSettings(s []byte) []byte {
	var out []byte
	copied := 0
	// cleanEnd marks the end of a non-space value word already proven to contain
	// no credential-shaped [A-Za-z0-9._~+/=-] run. Because ':' is outside that
	// class, any nested ':' starting at valStart < cleanEnd begins at a run
	// boundary inside the same clean word and therefore also holds no credential.
	cleanEnd := 0
	for i := 0; i < len(s); {
		matched := 0
		var kwLower string
		for _, w := range settingKeywords {
			if hasPrefixFoldASCII(s[i:], w) && i+len(w) < len(s) && (s[i+len(w)] == '=' || s[i+len(w)] == ':') {
				matched = len(w)
				kwLower = w
				break
			}
		}
		if matched == 0 {
			i++
			continue
		}
		kw := s[i : i+matched]
		sepPos := i + matched
		sep := s[sepPos]
		// otp requires a non-alphanumeric boundary on the left so ordinary words
		// ending in "otp" are not matched.
		if kwLower == "otp" && i > 0 && isASCIIAlnum(s[i-1]) {
			i++
			continue
		}
		valStart := sepPos + 1
		for valStart < len(s) && isASCIISpace(s[valStart]) {
			valStart++
		}
		if valStart >= len(s) {
			break
		}
		var valEnd int
		var knownClean bool
		if valStart < cleanEnd {
			valEnd = cleanEnd
			knownClean = true
		} else {
			valEnd = valStart
			for valEnd < len(s) && !isASCIISpace(s[valEnd]) {
				valEnd++
			}
		}
		if valEnd == valStart {
			i = valStart
			continue
		}
		if sep == ':' && isPackageShapedName(s, i, kw) {
			if knownClean || !ValueHoldsCredential(s[valStart:valEnd]) {
				cleanEnd = valEnd
				// Advance past separator and spaces so nested settings in val are still inspected.
				i = valStart
				continue
			}
		}
		out = append(out, s[copied:valStart]...)
		out = append(out, "***"...)
		copied = valEnd
		i = valEnd
	}
	if copied == 0 {
		return s
	}
	return append(out, s[copied:]...)
}

// --- Rule 6 (additive): Quoted JSON / JS / YAML keys -----------------------

func isQuotedCredKey(key []byte) bool {
	if len(key) == 0 {
		return false
	}
	if hasSuffixFoldASCII(key, "authorization") {
		return true
	}
	for _, u := range []string{"_auth_token", "_authtoken", "_password", "_auth"} {
		if hasSuffixFoldASCII(key, u) {
			return true
		}
	}
	for _, bare := range []string{"token", "password", "secret", "apikey", "api_key", "api-key", "otp"} {
		if equalFoldASCII(key, bare) {
			return true
		}
		if len(key) > len(bare) && hasSuffixFoldASCII(key, bare) {
			prev := key[len(key)-len(bare)-1]
			if prev == '_' || prev == '-' {
				return true
			}
			// camelCase: lower-case letter or digit followed by upper-case start of keyword.
			if isLowerOrDigit(prev) && isASCIIUpper(key[len(key)-len(bare)]) {
				return true
			}
		}
	}
	return false
}

func isQuotedKeyChar(b byte) bool {
	return isASCIIAlnum(b) || b == '_' || b == '.' || b == '/' || b == ':' || b == '@' || b == '-'
}

func redactQuotedKeys(s []byte) []byte {
	var out []byte
	copied := 0
	for i := 0; i < len(s); {
		q := s[i]
		if q != '"' && q != '\'' {
			i++
			continue
		}
		kStart := i + 1
		kEnd := kStart
		for kEnd < len(s) && isQuotedKeyChar(s[kEnd]) {
			kEnd++
		}
		if kEnd == kStart {
			i++
			continue
		}
		if kEnd >= len(s) {
			break
		}
		if s[kEnd] != q {
			// s[kStart:kEnd] contains no quotes; resume at kEnd (which may be the other quote).
			i = kEnd
			continue
		}
		j := kEnd + 1
		for j < len(s) && isASCIISpace(s[j]) {
			j++
		}
		if j >= len(s) {
			break
		}
		if s[j] != ':' {
			// If spaces followed the closing quote, s[kEnd] cannot open a quoted key
			// (spaces are not key chars) and s[kEnd+1:j] holds no quotes; jump to j.
			// Otherwise s[kEnd] may immediately open the next quoted key.
			if j > kEnd+1 {
				i = j
			} else {
				i = kEnd
			}
			continue
		}
		valStart := j + 1
		for valStart < len(s) && isASCIISpace(s[valStart]) {
			valStart++
		}
		if valStart >= len(s) {
			break
		}
		if !isQuotedCredKey(s[kStart:kEnd]) {
			i = j + 1
			continue
		}
		var valEnd int
		var rep string
		switch s[valStart] {
		case '"':
			valEnd = valStart + 1
			for valEnd < len(s) {
				if s[valEnd] == '\\' && valEnd+1 < len(s) {
					valEnd += 2
					continue
				}
				if s[valEnd] == '"' {
					valEnd++
					break
				}
				valEnd++
			}
			rep = `"***"`
		case '\'':
			valEnd = valStart + 1
			for valEnd < len(s) && s[valEnd] != '\'' {
				valEnd++
			}
			if valEnd < len(s) {
				valEnd++
			}
			rep = `'***'`
		default:
			valEnd = valStart
			for valEnd < len(s) && !isASCIISpace(s[valEnd]) && s[valEnd] != ',' && s[valEnd] != '}' && s[valEnd] != ']' {
				valEnd++
			}
			if valEnd == valStart {
				i = j + 1
				continue
			}
			rep = "***"
		}
		out = append(out, s[copied:valStart]...)
		out = append(out, rep...)
		copied = valEnd
		i = valEnd
	}
	if copied == 0 {
		return s
	}
	return append(out, s[copied:]...)
}

// --- Rule 7 (additive): CLI options & bare _auth* with separate-word value -

func isCLICredOptionName(opt []byte) bool {
	// Bare underscore-prefixed npm auth keys: _auth, _authToken, _auth_token, _password.
	for _, u := range []string{"_auth_token", "_authtoken", "_password", "_auth"} {
		if equalFoldASCII(opt, u) {
			return true
		}
	}
	// Strip optional leading '-' or '--' and optional host-scoped '//host/:' prefix.
	rest := opt
	hasFlagOrHost := false
	if len(rest) >= 2 && rest[0] == '-' && rest[1] == '-' {
		rest = rest[2:]
		hasFlagOrHost = true
	} else if len(rest) >= 1 && rest[0] == '-' {
		rest = rest[1:]
		hasFlagOrHost = true
	}
	if len(rest) >= 2 && rest[0] == '/' && rest[1] == '/' {
		idx := bytes.Index(rest[2:], []byte("/:"))
		if idx <= 0 {
			return false
		}
		rest = rest[2+idx+2:]
		hasFlagOrHost = true
	}
	if !hasFlagOrHost || len(rest) == 0 {
		return false
	}
	for _, suffix := range []string{
		"_auth_token", "_authtoken", "_password", "_auth",
		"authorization", "password", "api_key", "api-key", "apikey", "secret", "token",
	} {
		if hasSuffixFoldASCII(rest, suffix) {
			return true
		}
	}
	if equalFoldASCII(rest, "otp") {
		return true
	}
	if len(rest) > 3 && hasSuffixFoldASCII(rest, "otp") {
		prev := rest[len(rest)-4]
		if prev == '-' || prev == '_' || prev == '/' || prev == ':' {
			return true
		}
	}
	return false
}

func isCLIOptionTokenChar(b byte) bool {
	return !isASCIISpace(b) && b != '=' && b != ',' && b != ')' && b != ']' && b != '}' && b != '"' && b != '\'' && b != ';'
}

func redactCLIOptions(s []byte) []byte {
	var out []byte
	copied := 0
	for i := 0; i < len(s); {
		// Option tokens only start at start-of-line, whitespace, or an opening delimiter.
		if i > 0 && !isASCIISpace(s[i-1]) && !isOpeningDelim(s[i-1]) {
			i++
			continue
		}
		if s[i] != '-' && s[i] != '_' && !(s[i] == '/' && i+1 < len(s) && s[i+1] == '/') {
			i++
			continue
		}
		optEnd := i
		for optEnd < len(s) && isCLIOptionTokenChar(s[optEnd]) {
			optEnd++
		}
		if optEnd == i {
			i++
			continue
		}
		if optEnd >= len(s) {
			break
		}
		if !isASCIISpace(s[optEnd]) {
			// s[i:optEnd] has no spaces and s[optEnd] is a non-space terminator (never '-',
			// '_', or '/'), so no start inside [i, optEnd] can reach a space before optEnd.
			i = optEnd + 1
			continue
		}
		if !isCLICredOptionName(s[i:optEnd]) {
			i = optEnd
			continue
		}
		valStart := optEnd
		for valStart < len(s) && isASCIISpace(s[valStart]) {
			valStart++
		}
		if valStart >= len(s) {
			break
		}
		valEnd := valStart
		for valEnd < len(s) && !isASCIISpace(s[valEnd]) {
			valEnd++
		}
		if valEnd == valStart {
			i = optEnd
			continue
		}
		out = append(out, s[copied:valStart]...)
		out = append(out, "***"...)
		copied = valEnd
		i = valEnd
	}
	if copied == 0 {
		return s
	}
	return append(out, s[copied:]...)
}
