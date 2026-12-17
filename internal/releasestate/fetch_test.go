package releasestate

import (
	"strings"
	"testing"
)

func TestReleaseFetchFailure(t *testing.T) {
	const checkout = `/a\ b`
	const tag = "origin tag update rejected for v1.2.3; repair with git -C " + checkout + " tag -d v1.2.3 or git fetch --tags --force"
	const generic = "origin tag update was rejected; repair with git -C " + checkout + " fetch --tags --force"
	const transport = "transport failure fetching origin"
	const hint = "; origin must be fetchable with no agent and no credentials (anonymous HTTPS url, SSH pushurl is fine)"
	for _, tc := range []struct{ output, origin, want string }{
		{" ! [rejected] v1.2.3 -> v1.2.3\n", "/repo", tag},
		{"remote: ! [rejected] v9.9.9\n ! [rejected]\t v1.2.3\r\n ! [rejected] v2.0.0", "repo", tag},
		{" ! [rejected] \n ! [rejected] v1.2.3", "repo", tag},
		{strings.Repeat("x", 160000) + "\xff\n ! [rejected] v1.2.3", "repo", tag},
		{" ! [rejected] v1.2.3-rc1\n ! [rejected] v1.2.3", "repo", generic},
		{" ! [rejected] ;other", "repo", generic},
		{" ! [rejected] v1.2.3\xff", "repo", generic},
		{"remote: [rejected] v1.2.3", "/tmp/local repo.git", transport + " /tmp/local repo.git" + hint},
		{" ! [rejected]   ", "../repo", transport + " ../repo" + hint},
		{" ! [rejected]v1.2.3", "https://example.invalid/path?query", transport + hint},
		{"", "git@example.invalid:project.git", transport + hint},
		{"", "//example.invalid/share", transport + hint},
		{"", "/bad\tpath", transport + hint},
	} {
		if got := FetchFailure(tc.output, tc.origin, checkout); got != tc.want {
			t.Errorf("origin %q got %q, want %q", tc.origin, got, tc.want)
		}
	}
}
