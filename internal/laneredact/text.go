package laneredact

import "strings"

// Controls removes what a terminal would act on or hide (control characters,
// zero-width and direction marks) and puts the text on one line.
func Controls(text string) string {
	var out strings.Builder
	for i := 0; i < len(text); i++ {
		b := text[i]
		switch {
		case b == '\t' || b == '\n':
			out.WriteByte(' ')
		case b < ' ' || b == 0x7f:
		case hidden(text[i:]) > 0:
			i += hidden(text[i:]) - 1
		default:
			out.WriteByte(b)
		}
	}
	return out.String()
}

// hidden is the length of a UTF-8 sequence that is not shown: C1 controls,
// zero-width and direction marks, the byte order mark. It reads bytes, so
// that text that is not UTF-8 stays as it is.
func hidden(s string) int {
	switch {
	case len(s) >= 2 && s[0] == 0xc2 && s[1] >= 0x80 && s[1] <= 0x9f, strings.HasPrefix(s, "\u061c"):
		return 2
	case len(s) >= 3 && s[0] == 0xe2 && s[1] == 0x80 && (s[2] >= 0x8b && s[2] <= 0x8f || s[2] >= 0xa8 && s[2] <= 0xae),
		len(s) >= 3 && s[0] == 0xe2 && s[1] == 0x81 && s[2] >= 0xa0 && s[2] <= 0xaf,
		strings.HasPrefix(s, "\ufeff"):
		return 3
	}
	return 0
}

// Args prepares the values of a message that may hold several lines: every
// text in them loses its credentials (the password of an address, a token) and
// keeps its line breaks. The message's own words are safe's and stay.
func Args(args []any) []any {
	out := make([]any, len(args))
	for i, arg := range args {
		switch value := arg.(type) {
		case string:
			out[i] = Lines(value)
		case []string:
			lines := make([]string, len(value))
			for j := range value {
				lines[j] = Lines(value[j])
			}
			out[i] = lines
		case error:
			out[i] = Lines(value.Error())
		default:
			out[i] = arg
		}
	}
	return out
}

// Lines applies Redact to each line of a text.
func Lines(text string) string {
	if text == "" {
		return text
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = string(Redact([]byte(line)))
	}
	return strings.Join(lines, "\n")
}

// Text makes one printable line of text safe did not write (a child's
// message, an argument, a value of a package or a project): Controls, then
// Redact.
func Text(text string) string {
	return string(Redact([]byte(Controls(text))))
}
