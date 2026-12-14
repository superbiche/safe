package scanreport

import (
	"fmt"
	"strconv"
	"strings"
)

// SinceExpression expands only safe's compact durations. GNU date evaluates
// the result at the point of use, including local calendar days across DST.
// Other date expressions pass through unchanged.
func SinceExpression(spec string) (string, error) {
	if len(spec) < 2 || spec[0] < '0' || spec[0] > '9' {
		return spec, nil
	}
	number := spec[:len(spec)-1]
	var unit string
	switch spec[len(spec)-1] {
	case 's':
		unit = "seconds"
	case 'm':
		unit = "minutes"
	case 'h':
		unit = "hours"
	case 'd':
		unit = "days"
	case 'w':
		unit = "weeks"
	default:
		return spec, nil
	}
	if strings.Trim(number, "0123456789") != "" {
		// A date such as "2 days" is already GNU syntax. Never evaluate
		// a string such as "2-1w" as a shell arithmetic expression.
		if strings.Trim(number, "0123456789smhdw-") == "" {
			return "", fmt.Errorf("invalid duration")
		}
		return spec, nil
	}
	value, err := strconv.ParseUint(number, 10, 63)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d %s ago", value, unit), nil
}
