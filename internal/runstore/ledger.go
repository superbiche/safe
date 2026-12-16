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

var errLedger = errors.New("invalid follow ledger")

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

func ledgerList(raw json.RawMessage, optional bool) bool {
	if optional && (raw == nil || string(raw) == "null") {
		return true
	}
	var ids []string
	if json.Unmarshal(raw, &ids) != nil || ids == nil {
		return false
	}
	for _, id := range ids {
		if id == "" {
			return false
		}
	}
	return true
}

// SelectGeneration validates every origin, including those unrelated to the
// input. The first read only checks freshness. At commit the caller supplies
// the verified digest to detect a different statement for the same second.
// Older ledgers without a digest can still be upgraded on an equal generation.
func SelectGeneration(raw []byte, origin, stamp, digest string) (Generation, error) {
	incoming, err := followEpoch(stamp)
	if err != nil || !signedHost.MatchString(origin) || !utf8.Valid(raw) {
		return Generation{}, errLedger
	}
	doc, err := strictjson.ParseObject(raw)
	var origins map[string]map[string]json.RawMessage
	if err != nil || json.Unmarshal(doc["origins"], &origins) != nil || origins == nil {
		return Generation{}, errLedger
	}
	result := Generation{Action: "new"}
	for host, row := range origins {
		var accepted, priorDigest string
		if json.Unmarshal(row["accepted"], &accepted) != nil ||
			!ledgerList(row["applied"], false) || !ledgerList(row["replaced"], true) || !ledgerList(row["refused"], true) ||
			(row["statement_sha256"] != nil && json.Unmarshal(row["statement_sha256"], &priorDigest) != nil) {
			return Generation{}, errLedger
		}
		prior, err := followEpoch(accepted)
		if err != nil {
			return Generation{}, err
		}
		if host != origin {
			continue
		}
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
	return result, nil
}
