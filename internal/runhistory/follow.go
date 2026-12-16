package runhistory

import (
	"fmt"
	"os"
)

// FollowSummary consumes one outcome per input file, in processing order.
// No files is an earlier no-op in the runner. A verified file can still
// be stale or fail validation, so only signature skips reduce verified.
func FollowSummary(kind string, events []string) (message string, status int, err error) {
	if len(events) == 0 || (kind != "host-allow" && kind != "private-registry") {
		return "", 0, os.ErrInvalid
	}
	var current, skipped, stale, failed int
	for _, event := range events {
		switch event {
		case "applied":
		case "current":
			current++
		case "signature":
			skipped++
		case "stale":
			if kind != "host-allow" {
				return "", 0, os.ErrInvalid
			}
			stale++
		case "failed":
			failed++
		default:
			return "", 0, os.ErrInvalid
		}
	}
	if skipped+stale+failed != 0 {
		status = 1
	}
	if kind == "private-registry" {
		if current == len(events) {
			message = fmt.Sprintf("private-registry follow: already at the current generation (%d files)", current)
		}
	} else if current == len(events) {
		message = fmt.Sprintf("follow: already at the current generation (%d files)", current)
	} else {
		message = fmt.Sprintf("follow complete: %d verified, %d signature skips, %d freshness skips, %d files with validation errors or conflicts",
			len(events)-skipped, skipped, stale, failed)
	}
	return message, status, nil
}
