package main

import (
	"encoding/json"
	"io"
	"strconv"

	"github.com/superbiche/safe/internal/auditcli"
)

// No request or identity travels on argv. A count lets the caller check
// the complete handoff before it can process even the first identity.
func auditLaneRequest(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 1 || (args[0] != "lane-acceptances" && args[0] != "lane-revoke") {
		return 2
	}
	raw, err := io.ReadAll(in)
	if err != nil {
		return 3
	}
	rows, err := auditcli.ParseLaneRequest(args[0], raw)
	if err != nil {
		return 1
	}
	fields := make([]string, 0, 2+4*len(rows))
	fields = append(fields, args[0], strconv.Itoa(len(rows)))
	for _, row := range rows {
		value := strconv.FormatBool(row.OwnCleared)
		if args[0] == "lane-acceptances" {
			ids, err := json.Marshal(row.Advisories)
			if err != nil {
				return 3
			}
			value = string(ids)
		}
		fields = append(fields, row.Name, row.Version, row.Host, value)
	}
	return writeToolFields(out, fields)
}
