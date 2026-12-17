package releasestate

import (
	"fmt"
	"regexp"
	"strings"
)

// Git writes ref status lines in the C locale. Ignore progress, remote
// messages and the untrusted explanation after the source ref.
var rejected = regexp.MustCompile(`^ ! \[rejected\][[:space:]]+([^[:space:]]+)`)
var repairTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
var localOrigin = regexp.MustCompile(`^(/|\./|\.\./)[-a-zA-Z0-9._/ +]+$`)

// FetchFailure returns a diagnostic, never a command to execute. The shell
// supplies the checkout already quoted for its own operator instructions.
func FetchFailure(output, origin, quotedCheckout string) string {
	for line := range strings.Lines(output) {
		match := rejected.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		if tag := match[1]; repairTag.MatchString(tag) {
			return fmt.Sprintf("origin tag update rejected for %s; repair with git -C %s tag -d %s or git fetch --tags --force", tag, quotedCheckout, tag)
		}
		return "origin tag update was rejected; repair with git -C " + quotedCheckout + " fetch --tags --force"
	}
	// A URL can carry private values outside the userinfo component too.
	// Retain the useful missing-directory hint only for plain local paths.
	hint := ""
	if localOrigin.MatchString(origin) && !strings.HasPrefix(origin, "//") {
		hint = " " + origin
	}
	return "transport failure fetching origin" + hint + "; origin must be fetchable with no agent and no credentials (anonymous HTTPS url, SSH pushurl is fine)"
}
