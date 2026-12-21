// Package runhistory reads the runner's stored reports. No read initializes
// a store or executes a runner, package or container.
package runhistory

import (
	"bufio"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/scanreport"
)

// Since expands compact durations like safe audit. Keep the runner's
// original GNU date convention for other input (e.g. "2 hours").
func Since(spec string) (string, error) {
	expr, err := scanreport.SinceExpression(spec)
	if err != nil || expr == "" {
		return "", errors.New("invalid duration")
	}
	if expr == spec {
		expr += " ago"
	}
	return expr, nil
}

// Require the timestamp shape the writers use. time.Parse alone also
// accepts a one-digit hour and offsets such as +24:00 or +01:60.
var timestamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

func selected(line string, blocked bool, cutoff *int64) bool {
	if blocked && !strings.Contains(line, "BLOCKED") && !strings.Contains(line, "REFUSED") && !strings.Contains(line, "VERSION_MISMATCH") {
		return false
	}
	if cutoff == nil {
		return true
	}
	stamp, _, _ := strings.Cut(line, " ")
	if !timestamp.MatchString(stamp) {
		return false
	}
	instant, err := time.Parse(time.RFC3339, stamp)
	return err == nil && instant.Unix() >= *cutoff
}

// No predicate needs a whole record on an unfiltered read. Keep only the
// last byte across chunks so a very long line can reach a short reader early.
func copyAudit(in io.Reader, out io.Writer) error {
	buf := make([]byte, 32*1024)
	last := byte('\n')
	for {
		n, err := in.Read(buf)
		if n > 0 {
			last = buf[n-1]
			if written, e := out.Write(buf[:n]); e != nil {
				return e
			} else if written != n {
				return io.ErrShortWrite
			}
		}
		if err == io.EOF {
			if last != '\n' {
				_, err = io.WriteString(out, "\n")
				return err
			}
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// Audit preserves append order and the original bytes, including invalid
// UTF-8. Like awk, terminate even an unterminated final record with LF.
func Audit(in io.Reader, out io.Writer, blocked bool, cutoff *int64) error {
	if !blocked && cutoff == nil {
		return copyAudit(in, out)
	}
	r := bufio.NewReader(in)
	for {
		line, err := r.ReadString('\n')
		if err != nil && err != io.EOF {
			return err
		}
		if len(line) > 0 && selected(strings.TrimSuffix(line, "\n"), blocked, cutoff) {
			if !strings.HasSuffix(line, "\n") {
				line += "\n"
			}
			if _, e := io.WriteString(out, line); e != nil {
				return e
			}
		}
		if err == io.EOF {
			return nil
		}
	}
}

// AuditFile only announces a framed stream after opening a regular log.
// Empty streams are legitimate. Any later failure still reaches the caller.
func AuditFile(path string, out io.Writer, blocked bool, cutoff *int64, framed bool) error {
	file, err := openRegular(path)
	if err != nil {
		return err
	}
	defer file.Close()
	if framed {
		if _, err := io.WriteString(out, "audit\x00"); err != nil {
			return err
		}
	}
	return Audit(file, out, blocked, cutoff)
}
