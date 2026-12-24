package npmgate

import (
	"strings"

	"github.com/superbiche/safe/internal/laneredact"
)

// invisible are the UTF-8 sequences a terminal would act on or hide: C1
// controls, zero-width and bidirectional marks, the byte order mark.
var invisible = func() []string {
	var s []string
	for b := 0x80; b <= 0x9f; b++ {
		s = append(s, string([]byte{0xc2, byte(b)}))
	}
	for _, r := range [][2]int{{0x8b, 0x8f}, {0xa8, 0xae}} {
		for b := r[0]; b <= r[1]; b++ {
			s = append(s, string([]byte{0xe2, 0x80, byte(b)}))
		}
	}
	for b := 0xa0; b <= 0xaf; b++ {
		s = append(s, string([]byte{0xe2, 0x81, byte(b)}))
	}
	return append(s, "\xef\xbb\xbf", "\xd8\x9c")
}()

// CleanControls removes what a terminal would act on from text that comes
// from the caller, and flattens tabs and line breaks to spaces.
func CleanControls(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\t' || c == '\n':
			b.WriteByte(' ')
		case c < 0x20 || c == 0x7f:
		default:
			b.WriteByte(c)
		}
	}
	out := b.String()
	for _, seq := range invisible {
		out = strings.ReplaceAll(out, seq, "")
	}
	return out
}

// Clean is CleanControls with credentials redacted: what may reach the
// operator's terminal of a caller's argument.
func Clean(s string) string {
	cleaned := CleanControls(s)
	if cleaned == "" {
		return ""
	}
	return string(laneredact.Redact([]byte(cleaned)))
}
