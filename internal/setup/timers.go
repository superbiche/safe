package setup

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/systemd"
)

const (
	reviewTimer = "safe-host-allow-review"
	scanTimer   = "safe-tools-scan"
)

func (s *session) unitDir() string { return s.roots.Home + "/.config/systemd/user" }

// unitText is a unit for the roots of this installation. A unit names its paths
// by %h, which the service manager replaces by the home. Roots elsewhere are
// written out, and quoted there as a unit wants it.
func unitText(text, home, bin string, usual bool) string {
	if usual {
		return text
	}
	// A value in double quotes has escapes, and one without is taken as it is. A
	// percent sign starts a specifier in both.
	plain := func(path string) string { return strings.ReplaceAll(path, "%", "%%") }
	inQuotes := func(path string) string {
		return strings.NewReplacer("%", "%%", `\`, `\\`, `"`, `\"`).Replace(path)
	}
	var out strings.Builder
	for line := range strings.Lines(text) {
		escape := plain
		if strings.Contains(line, `"`) {
			escape = inQuotes
		}
		out.WriteString(strings.NewReplacer("%h/.local/bin", escape(bin), "%h", escape(home)).Replace(line))
	}
	return out.String()
}

func (s *session) installTimer(name, what string) {
	r, dir := s.roots, s.unitDir()
	if strings.ContainsAny(r.Bin, `'"\`) {
		s.warn("the %s is not installed: the service manager starts no program whose path has a quote or a backslash (%s)", what, r.Bin)
		return
	}
	usual := s.userHome() && roots.Same(r.Bin, s.passwd+"/.local/bin")
	err := ensureDirs(dir)
	for _, unit := range []string{name + ".service", name + ".timer"} {
		if err == nil {
			err = replaceFile(dir+"/"+unit, 0o644, unitText(systemd.Unit(unit), r.Home, r.Bin, usual))
		}
	}
	enable := "enable with: systemctl --user daemon-reload && systemctl --user enable --now " + name + ".timer"
	switch {
	case err != nil:
		s.warn("cannot install the %s: %v", what, err)
	case !s.userHome():
		s.warn("the home is not the passwd home: the %s units were written to %s and NOT enabled (the service manager runs for the passwd home); %s", name, dir, enable)
	case s.systemctl("daemon-reload") == nil && s.systemctl("enable", "--now", name+".timer") == nil:
		s.info("enabled %s (%s.timer)", what, name)
	default:
		s.warn("the service manager of this user could not be reached; the %s units are in %s; %s", name, dir, enable)
	}
}

// removeTimers stops the timers safe installed: they would start a program that
// is gone.
func (s *session) removeTimers() {
	var removed []string
	for _, name := range []string{reviewTimer, scanTimer} {
		timer, service := s.unitDir()+"/"+name+".timer", s.unitDir()+"/"+name+".service"
		if !exists(timer) && !exists(service) {
			continue
		}
		if s.userHome() && s.systemctl("disable", "--now", name+".timer") != nil {
			s.warn("%s.timer could not be stopped; it ends with this session of the service manager", name)
		}
		s.remove(timer, service)
		removed = append(removed, name)
	}
	if len(removed) > 0 && s.userHome() {
		s.systemctl("daemon-reload")
	}
	s.list("removed timers", removed)
}

// systemctl speaks to the service manager of this user, only when the roots
// are in its home. A shell started by "safe release follow" does not name the
// runtime directory.
func (s *session) systemctl(args ...string) error {
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
	defer cancel()
	runtime := s.h.Caller.Get("XDG_RUNTIME_DIR")
	if runtime == "" {
		runtime = fmt.Sprintf("/run/user/%d", os.Getuid())
	}
	cmd := s.h.Command(ctx, "systemctl", append([]string{"--user"}, args...)...)
	cmd.Env = append(cmd.Env, "HOME="+s.passwd, "XDG_RUNTIME_DIR="+runtime)
	return cmd.Run()
}
