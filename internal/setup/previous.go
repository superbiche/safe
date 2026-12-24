package setup

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/superbiche/safe/internal/roots"
)

// What earlier releases installed and this one does not: programs that were
// several files and read others beside them, and the support of zsh.
var (
	previousBin    = []string{"safe-gate-lib.sh", "safe-agent-contract.json", "safe-tools.list", "safe-env.list", "safe-install"}
	previousConfig = []string{"install-wrappers.zsh", "gate-lib.sh", "agent-contract.json", "scanner.mjs"}
	previousTrees  = []string{".config/safe-run", ".config/safe-audit", ".local/share/safe-run", ".local/share/safe-audit"}
)

// removePrevious takes away what an earlier release left. The lines of the
// .zshrc go first: one that names a file that is gone would complain in every
// new shell.
func (s *session) removePrevious() {
	r := s.roots
	s.cleanZshrc()
	for _, name := range previousBin {
		s.remove(r.Bin + "/" + name)
	}
	for _, name := range previousConfig {
		s.remove(r.Config + "/" + name)
	}
	for _, dir := range []string{r.Completions, r.Home + "/" + roots.ZshCompletions} {
		if raw, err := os.ReadFile(dir + "/_safe"); err == nil && strings.HasPrefix(string(raw), "#compdef safe ") {
			s.remove(dir + "/_safe")
		}
	}
}

func (s *session) cleanZshrc() {
	r := s.roots
	lines := []string{
		`source "$HOME/.config/safe/install-wrappers.zsh"`,
		`source ~/.config/safe/install-wrappers.zsh`,
		`source ` + quoted(r.Config+"/install-wrappers.zsh"),
		`source "` + r.Config + `/install-wrappers.zsh"`,
		`source "$HOME/.config/safe-run/install-wrappers.zsh"`,
		`source ~/.config/safe-run/install-wrappers.zsh`,
		`fpath=("$HOME/.local/share/zsh/site-functions" $fpath)`,
		`fpath=("$HOME/.config/safe-run/completions" $fpath)`,
	}
	for _, dir := range []string{r.Completions, r.Home + "/" + roots.ZshCompletions} {
		lines = append(lines, `fpath=(`+quoted(dir)+` $fpath)`, `fpath=("`+dir+`" $fpath)`)
	}
	// The file is the operator's and often a link into their dotfiles: the link
	// stays, and what it leads to keeps its mode.
	path, err := filepath.EvalSymlinks(r.Zshrc)
	if err != nil {
		return
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		s.warn("%s could not be read, so the lines safe wrote in it are still there: %v", r.Zshrc, err)
		return
	}
	text := withoutLines(string(raw), lines)
	if text == string(raw) {
		return
	}
	if err := replaceFile(path, info.Mode().Perm(), text); err != nil {
		s.warn("the lines safe wrote in %s are still there: %v", r.Zshrc, err)
		return
	}
	s.info("removed the lines safe wrote in %s", r.Zshrc)
}

// quoted is a word a shell reads back as it is.
func quoted(word string) string { return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'" }
