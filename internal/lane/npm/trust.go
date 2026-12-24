package npm

import (
	"bytes"
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/lane"
)

// ManagerTrust is what the version manager says of its own trust: whether it
// answers its own questions, and under which directories it trusts every
// configuration file. Anything unexpected is not read, with the reason, and
// never "nothing is trusted". Paths are the manager's own strings: whoever
// shows one protects the terminal.
type ManagerTrust struct {
	Manager string        `json:"manager"` // absent, unknown, relative or found
	Path    *string       `json:"manager_path"`
	Read    bool          `json:"read"`
	Reason  *string       `json:"reason"`
	Yes     *bool         `json:"yes"`
	YesFrom *string       `json:"yes_from"`
	Trusted []TrustedPath `json:"trusted_config_paths"`
}

// TrustedPath is a directory and where the setting comes from: settings, or
// the variable that takes the place of the manager's files.
type TrustedPath struct {
	Path string `json:"path"`
	From string `json:"from"`
}

// Trust asks the version manager the gate would start. One found through a
// relative entry of PATH, and a file that cannot be told from safe's wrapper,
// are never started.
func Trust(ctx context.Context, g *gate.Gate) ManagerTrust {
	path, found, refusal := g.FindManager()
	switch {
	case refusal != nil && refusal.Unread != "":
		return ManagerTrust{Manager: "unknown", Path: &refusal.Unread, Reason: orNull("this file could not be read to check whether it is safe's own wrapper, so it was not started")}
	case refusal != nil:
		return ManagerTrust{Manager: "relative", Reason: orNull(refusal.Reason + ", so it was not started")}
	case !found:
		return ManagerTrust{Manager: "absent"}
	}
	trust := ManagerTrust{Manager: "found", Path: &path}
	yes, err := managerSetting(ctx, g, path, "yes")
	if err == nil && yes != "true" && yes != "false" {
		err = fmt.Errorf("its answer to `mise settings get yes` is neither true nor false")
	}
	var directories []string
	if err == nil {
		var list string
		if list, err = managerSetting(ctx, g, path, "trusted_config_paths"); err == nil {
			var ok bool
			if directories, ok = tomlStrings(list); !ok {
				err = fmt.Errorf("its answer to `mise settings get trusted_config_paths` is not a list of strings")
			}
		}
	}
	if err != nil {
		trust.Reason = orNull(err.Error())
		return trust
	}
	from := func(variable string) string {
		if g.Host.Caller.Get(variable) != "" {
			return variable
		}
		return "settings"
	}
	answers := yes == "true"
	trust.Read, trust.Yes, trust.Trusted = true, &answers, []TrustedPath{}
	if answers {
		trust.YesFrom = orNull(from("MISE_YES"))
	}
	for _, directory := range directories {
		trust.Trusted = append(trust.Trusted, TrustedPath{directory, from("MISE_TRUSTED_CONFIG_PATHS")})
	}
	return trust
}

const (
	settingSize = 64 << 10
	settingTime = 10 * time.Second
)

// managerSetting asks from /, so that no project's file is in the answer.
func managerSetting(ctx context.Context, g *gate.Gate, manager, name string) (string, error) {
	cmd := g.Host.AsCaller(context.Background(), manager, "settings", "get", name)
	var out bytes.Buffer
	cmd.Dir, cmd.Stdout = "/", &out
	code := lane.Limited(ctx)(cmd, settingTime)
	switch {
	case out.Len() > settingSize:
		return "", fmt.Errorf("its answer to `mise settings get %s` is longer than %d bytes", name, settingSize)
	case code != 0:
		return "", fmt.Errorf("`mise settings get %s` failed (exit %d)", name, code)
	}
	return strings.TrimRight(out.String(), "\n"), nil
}

// tomlStrings reads the list of strings the manager prints, in the forms it
// was measured to print (tests/live/lane_manager_answer.sh): strings of any of
// TOML's four kinds, separated by a comma and a space. Any other shape is no
// answer.
func tomlStrings(text string) (list []string, ok bool) {
	if text == "[]" {
		return []string{}, true
	}
	rest, ok := strings.CutPrefix(text, "[")
	for ok {
		var value string
		if value, rest, ok = tomlString(rest); !ok {
			break
		}
		list = append(list, value)
		if rest == "]" {
			return list, true
		}
		rest, ok = strings.CutPrefix(rest, ", ")
	}
	return nil, false
}

func tomlString(text string) (value, rest string, ok bool) {
	if text == "" || text[0] != '"' && text[0] != '\'' {
		return "", "", false
	}
	mark := text[:1]
	long := strings.HasPrefix(text, mark+mark+mark)
	end := mark
	if text = text[1:]; long {
		end = mark + mark + mark
		// A line that ends right after the mark is not part of the string.
		text = strings.TrimPrefix(text[2:], "\n")
	}
	var b strings.Builder
	for text != "" {
		if after, closed := strings.CutPrefix(text, end); closed {
			// Up to two marks before the closing three belong to the string.
			for n := 0; long && n < 2 && strings.HasPrefix(after, mark); n++ {
				b.WriteString(mark)
				after = after[1:]
			}
			return b.String(), after, true
		}
		c := text[0]
		switch {
		case c == '\\' && mark == `"`:
			char, _, tail, err := strconv.UnquoteChar(text, '"')
			if err != nil || !strings.ContainsRune(`"\btnfru`, rune(text[1])) || char >= 0xD800 && char < 0xE000 {
				return "", "", false
			}
			b.WriteRune(char)
			text = tail
			continue
		case c == '\n' && !long, c < 0x20 && c != '\t' && c != '\n', c == 0x7f:
			return "", "", false
		}
		b.WriteByte(c)
		text = text[1:]
	}
	return "", "", false
}
