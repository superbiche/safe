package auditcli

import (
	"slices"
	"testing"
)

func TestPrivateArgs(t *testing.T) {
	const npm, python, goCmd = "private-npm-project", "private-python-project", "private-go"
	for _, verb := range []string{npm, python, goCmd} {
		for _, tc := range []struct{ args, want []string }{
			{nil, nil},
			{[]string{"--"}, []string{"--"}},
			{[]string{"--gate", "--", "--gate", "", "--", "end", "--gate", "--", "\xff\n"}, []string{"--gate", "--gate", "--"}},
			{[]string{"--gate", "end"}, []string{"--gate"}},
		} {
			got, err := ParsePrivateArgs(verb, tc.args)
			if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("%s %q: %q, %v", verb, tc.args, got, err)
			}
		}
		for _, flag := range []string{"--gate", "--project-dir", "--tool", "--class", "--npm-userconfig", "--npm-globalconfig", "--bad", "x:--", "end", ""} {
			valid := flag == "--gate" || (verb != python && flag == "--project-dir") ||
				(verb == npm && slices.Contains([]string{"--tool", "--class", "--npm-userconfig", "--npm-globalconfig"}, flag))
			got, err := ParsePrivateArgs(verb, []string{flag, "--gate"})
			want := "unknown " + verb + " flag: " + flag
			if valid {
				if err != nil || !slices.Equal(got, []string{flag}) {
					t.Fatalf("%s %q: %q, %v", verb, flag, got, err)
				}
				want = flag + " requires a value"
			} else if err == nil || err.Error() != want {
				t.Fatalf("%s %q: %v", verb, flag, err)
			}
			if _, err := ParsePrivateArgs(verb, []string{flag}); err == nil || err.Error() != want {
				t.Fatalf("%s %q: %v, want %q", verb, flag, err, want)
			}
		}
	}
}
