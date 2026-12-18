package runstore

import (
	"encoding/json"
	"errors"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/strictjson"
)

// Generation is the transition for one origin. Keep the original spelling
// of an accepted instant on replay, including when its UTC offset changes.
type Generation struct {
	Action string
	Prior  string
}

var errLedger = errors.New("malformed follow-state")

// Match the runner's GNU date conversion. After checking the fixed spelling,
// GNU date bounds the total offset in minutes, including either sign of 24:00.
func followEpoch(stamp string) (int64, error) {
	if !signedStamp.MatchString(stamp) {
		return 0, errLedger
	}
	t, err := time.Parse("2006-01-02T15:04:05", stamp[:19])
	if err != nil {
		return 0, errLedger
	}
	if stamp[19] == 'Z' {
		return t.Unix(), nil
	}
	hours, _ := strconv.Atoi(stamp[20:22])
	minutes, _ := strconv.Atoi(stamp[23:25])
	offset := 60*hours + minutes
	if offset > 24*60 {
		return 0, errLedger
	}
	if stamp[19] == '-' {
		offset = -offset
	}
	return t.Unix() - int64(offset)*60, nil
}

func ledgerList(raw json.RawMessage, optional bool) ([]string, error) {
	if optional && (raw == nil || string(raw) == "null") {
		return []string{}, nil
	}
	var ids []string
	if json.Unmarshal(raw, &ids) != nil || ids == nil {
		return nil, errLedger
	}
	for _, id := range ids {
		if id == "" {
			return nil, errLedger
		}
	}
	return ids, nil
}

// SelectGeneration validates every origin, including those unrelated to the
// input. The first read only checks freshness. At commit the caller supplies
// the verified digest to detect a different statement for the same second.
// Older ledgers without a digest can still be upgraded on an equal generation.
func SelectGeneration(raw []byte, origin, stamp, digest string) (Generation, error) {
	g, _, err := readGeneration(raw, origin, stamp, digest)
	return g, err
}

type marks struct {
	applied, replaced, refused []string
}

func readGeneration(raw []byte, origin, stamp, digest string) (Generation, marks, error) {
	incoming, err := followEpoch(stamp)
	if err != nil || !signedHost.MatchString(origin) || !utf8.Valid(raw) {
		return Generation{}, marks{}, errLedger
	}
	doc, err := strictjson.ParseObject(raw)
	var origins map[string]map[string]json.RawMessage
	if err != nil || json.Unmarshal(doc["origins"], &origins) != nil || origins == nil {
		return Generation{}, marks{}, errLedger
	}
	result := Generation{Action: "new"}
	var current marks
	for host, row := range origins {
		var accepted, priorDigest string
		applied, appliedErr := ledgerList(row["applied"], false)
		replaced, replacedErr := ledgerList(row["replaced"], true)
		refused, refusedErr := ledgerList(row["refused"], true)
		if appliedErr != nil || replacedErr != nil || refusedErr != nil || json.Unmarshal(row["accepted"], &accepted) != nil ||
			(row["statement_sha256"] != nil && json.Unmarshal(row["statement_sha256"], &priorDigest) != nil) {
			return Generation{}, marks{}, errLedger
		}
		prior, err := followEpoch(accepted)
		if err != nil {
			return Generation{}, marks{}, errors.New("malformed timestamp in follow-state")
		}
		if host != origin {
			continue
		}
		current = marks{applied, replaced, refused}
		result.Prior = accepted
		switch {
		case incoming < prior:
			result.Action = "older"
		case incoming > prior:
			result.Action = "new"
		case digest != "" && priorDigest != "" && priorDigest != digest:
			result.Action = "collision"
		default:
			result.Action = "current"
		}
	}
	return result, current, nil
}
