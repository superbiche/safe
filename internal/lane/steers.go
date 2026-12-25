package lane

import (
	"regexp"
	"slices"
	"strings"
)

var (
	steeringName = strings.Fields(`PWD OLDPWD PATH HOME USER LOGNAME TMPDIR TMP TEMP SHELL IFS ENV SHELLOPTS CDPATH GLOBIGNORE FUNCNEST EXECIGNORE
		POSIXLY_CORRECT SHLVL _ ZDOTDIR FPATH GLIBC_TUNABLES GCONV_PATH LIBPATH SHLIB_PATH NODE NODEBUG INIT_CWD PROJECT_CWD PREFIX DESTDIR
		PROXY LANG LANGUAGE TZ TZDIR COMSPEC SYSTEMROOT EDITOR VISUAL TERM NO_COLOR FORCE_COLOR GODEBUG GOROOT CI CONTINUOUS_INTEGRATION
		BUILD_NUMBER RUN_ID CLAUDECODE OPENCODE`)
	steeringForm = regexp.MustCompile(`\A(?:(?:BASH|ZSH_|KSH_|LD_|DYLD_|MALLOC_|NODE_|UV_|V8_|OPENSSL_|SSL_|CURL_|GIT_|SSH_|NPM_|PNPM_|YARN_|BERRY_|BUN_|XDG_|SAFE_|MISE_|ASDF_|COREPACK_|NVM_|VOLTA_|FNM_|NODENV_|LC_|CI_|CODEX_|GITHUB_).*|.*_(?:PROXY|CI))\z`)
)

// Steers reports whether a variable of that name changes what a program does.
// Such a one is never carried as a credential of the operator's own files.
func Steers(name string) bool {
	switch name {
	case "NPM_TOKEN", "NODE_AUTH_TOKEN", "YARN_AUTH_TOKEN", "BUN_AUTH_TOKEN", "GITHUB_TOKEN":
		return false
	}
	upper := strings.ToUpper(name)
	return slices.Contains(steeringName, upper) || steeringForm.MatchString(upper)
}
