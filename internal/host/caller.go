package host

import (
	"bufio"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/seam"
)

// CallerTool finds a program the way the caller's shell does: the first
// executable of that name on the caller's PATH, where an empty entry is the
// current directory. Without a PATH nothing is found. A name with a slash is a
// path. Empty when there is none.
func (h *Host) CallerTool(name string) string {
	if strings.Contains(name, "/") {
		if Executable(name) {
			return name
		}
		return ""
	}
	list, set := h.Caller.Lookup("PATH")
	if !set {
		return ""
	}
	for dir := range strings.SplitSeq(list, ":") {
		if dir == "" {
			dir = "."
		}
		if path := strings.TrimSuffix(dir, "/") + "/" + name; Executable(path) {
			return path
		}
	}
	return ""
}

// PasswdHome is the home the system gives this user, whatever HOME says: from
// /etc/passwd, then from the name service for a user it holds (systemd-homed,
// LDAP). Empty when neither names one.
func PasswdHome() string {
	if home, ok := seam.Value("passwd_home"); ok {
		return home
	}
	uid := strconv.Itoa(os.Getuid())
	if file, err := os.Open("/etc/passwd"); err == nil {
		defer file.Close()
		for lines := bufio.NewScanner(file); lines.Scan(); {
			if home, ok := passwdHome(lines.Text(), uid); ok {
				return home
			}
		}
	}
	getent, err := Tool("getent")
	if err != nil {
		return ""
	}
	cmd := exec.Command(getent, "passwd", uid)
	cmd.Env = []string{"PATH=" + SystemPath(), "LC_ALL=C"}
	line, err := cmd.Output()
	if err != nil {
		return ""
	}
	home, _ := passwdHome(strings.TrimSuffix(string(line), "\n"), uid)
	return home
}

func passwdHome(line, uid string) (string, bool) {
	field := strings.Split(line, ":")
	if len(field) < 6 || field[2] != uid {
		return "", false
	}
	return field[5], true
}
