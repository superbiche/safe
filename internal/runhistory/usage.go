package runhistory

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"strings"
	"syscall"
	"time"
)

type usage struct {
	count int
	last  string
	epoch int64
}

// Match date +%s precision and the first occurrence on ties. Read executions
// first so an equally recent gate event does not replace their spelling.
func (u *usage) add(stamp string) {
	u.count++
	if !timestamp.MatchString(stamp) {
		return
	}
	t, err := time.Parse(time.RFC3339, stamp)
	if err == nil && t.Unix() >= 0 && (u.last == "" || t.Unix() > u.epoch) {
		u.last, u.epoch = stamp, t.Unix()
	}
}

func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, os.ErrInvalid
	}
	return f, nil
}

type usageIndex map[string]*usage

// Keep only reviewed names. A malformed execution stream used to make
// jq -s discard the whole stream. Never mix a parsed prefix into the counts.
func (idx usageIndex) executions(in io.Reader) error {
	dec := json.NewDecoder(in)
	dec.UseNumber()
	for {
		var event map[string]any
		if err := dec.Decode(&event); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		if name, ok := event["package"].(string); ok {
			if u := idx[name]; u != nil {
				stamp, _ := event["timestamp"].(string)
				u.add(stamp)
			}
		}
	}
}

func (idx usageIndex) gateEvents(in io.Reader) {
	longest := 0
	for name := range idx {
		longest = max(longest, len(name))
	}
	r := bufio.NewReader(in)
	for {
		line, err := r.ReadString('\n')
		if err != nil && err != io.EOF {
			return
		}
		f := strings.SplitN(strings.TrimSuffix(line, "\n"), " | ", 7)
		if len(f) >= 6 && f[3] == "GATE" {
			switch f[5] {
			case "HOST_ALLOW_OVERRIDE", "ALLOWED_VIA_FOLLOWED_GRANT", "RECORDED_BLOCK_OVERRIDE_TTY":
				// Bash matches both a bare name and name@anything. Preserve
				// scoped names, including versions with another @.
				spec := f[2]
				if u := idx[spec]; u != nil {
					u.add(f[0])
				}
				for i := 1; i < len(spec) && i <= longest; i++ {
					if spec[i] == '@' {
						if u := idx[spec[:i]]; u != nil {
							u.add(f[0])
						}
					}
				}
			}
		}
		if err == io.EOF {
			return
		}
	}
}

func (r *Review) observe(hostLog, gateLog string) {
	if len(r.Entries) == 0 {
		return
	}
	idx := usageIndex{}
	for _, entry := range r.Entries {
		idx[entry.Name] = &usage{}
	}
	if f, err := openRegular(hostLog); err == nil {
		if idx.executions(f) != nil {
			for _, u := range idx {
				*u = usage{}
			}
		}
		f.Close()
	}
	if f, err := openRegular(gateLog); err == nil {
		idx.gateEvents(f)
		f.Close()
	}
	for i := range r.Entries {
		entry := &r.Entries[i]
		u := idx[entry.Name]
		entry.TimesUsed, entry.NeverUsed, entry.LastUsed = u.count, u.count == 0, nil
		if u.last != "" {
			entry.LastUsed = &u.last
		}
	}
}
