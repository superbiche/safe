package releasestate

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"time"
)

type pass struct {
	Schema          string  `json:"schema"`
	Time            string  `json:"time"`
	InstalledBefore string  `json:"installed_before"`
	Candidate       *string `json:"candidate"`
	Verdict         string  `json:"verdict"`
}

var timestamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

func parse(stamp, verdict string) (time.Time, error) {
	if !timestamp.MatchString(stamp) || (verdict != "installed" && verdict != "nothing-newer" && verdict != "refused") {
		return time.Time{}, os.ErrInvalid
	}
	return time.Parse(time.RFC3339, stamp)
}

// Compose produces the entire document before the caller stages a rename.
func Compose(stamp, before, candidate, verdict string) ([]byte, error) {
	if _, err := parse(stamp, verdict); err != nil {
		return nil, err
	}
	p := pass{Schema: schema, Time: stamp, InstalledBefore: before, Verdict: verdict}
	if candidate != "" {
		p.Candidate = &candidate
	}
	return json.Marshal(p)
}

// Report validates the exact keys but leaves the original object (including
// extension fields) to the doctor's JSON renderer.
func Report(raw string, now int64) (line, warning string, err error) {
	doc, err := object(raw)
	if err != nil {
		return "", "", err
	}
	version, _ := text(doc["schema"])
	stamp, _ := text(doc["time"])
	verdict, _ := text(doc["verdict"])
	_, before := text(doc["installed_before"])
	c := doc["candidate"]
	_, candidate := text(c)
	t, err := parse(stamp, verdict)
	if err != nil || version != schema || !before || (c != nil && string(c) != "null" && !candidate) {
		return "", "", os.ErrInvalid
	}
	age := max(now-t.Unix(), int64(0))
	switch {
	case verdict == "refused":
		warning = "release follow last pass refused; run safe release follow"
	case age > 3*86400:
		warning = "release follow last pass is stale (older than 3 days); run safe release follow"
	}
	n, unit := age, "s"
	switch {
	case age >= 86400:
		n, unit = age/86400, "d"
	case age >= 3600:
		n, unit = age/3600, "h"
	case age >= 60:
		n, unit = age/60, "m"
	}
	return fmt.Sprintf("release follow: %s %d%s ago", verdict, n, unit), warning, nil
}
