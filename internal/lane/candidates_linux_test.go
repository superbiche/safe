package lane

import (
	"strings"
	"testing"
)

func TestTheCommandOfACandidateCanBePasted(t *testing.T) {
	for word, want := range map[string]string{
		"left@1.0.0": "left@1.0.0", "@scope/left@1.0.0": "@scope/left@1.0.0", "--with=a/b:^1": "--with=a/b:^1",
		"": "''", "a b": "'a b'", "it's": `'it'\''s'`, "~/x": "'~/x'", "$(id)": "'$(id)'", "x;y": "'x;y'", "--filter=./a*": "'--filter=./a*'",
	} {
		if got := quoted(word); got != want {
			t.Errorf("%q: got %s, want %s", word, got, want)
		}
	}
	got := strings.Join(Reworded([]string{"install", "a@1", "-D", "b@1", "a@1"}, []string{"a@1", "c@1"}, []string{"a@2"}), " ")
	if got != "install -D b@1 a@1 a@2" {
		t.Errorf("got %q: one word is replaced for each that is named", got)
	}
}
