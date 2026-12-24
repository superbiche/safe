package callerenv

import (
	"slices"
	"testing"
)

func TestTheCallerEnvironmentIsGivenBackToTheDelegateAsItCame(t *testing.T) {
	in := []string{"PATH=/a:/b", "npm_config_registry=https://r/", "npm-hyphen=1", "BASH_FUNC_x%%=() { :; }", "HOME=/home/me", "SAFE_NOTE=mine", "EMPTY="}
	e := Capture(in)
	if got := e.ForDelegate(); !slices.Equal(got, in) {
		t.Fatalf("delegate environment = %q, want %q", got, in)
	}
}

func TestTheGateStateNeverReachesTheDelegate(t *testing.T) {
	e := Capture([]string{"SAFE_GATE_SOCKET_CONSENT_GIVEN=1", "SAFE_INSTALL_X=1", "SAFE_REUSE_STAGING=/x", "SAFE_INSTALL_TIMEOUT_SECONDS=900", "A=1"})
	if got := e.ForDelegate(); !slices.Equal(got, []string{"SAFE_INSTALL_TIMEOUT_SECONDS=900", "A=1"}) {
		t.Fatalf("delegate environment = %q", got)
	}
}

func TestAProgramOfSafeGetsNoSafeNameButTheAcceptedDeadlines(t *testing.T) {
	e := Capture([]string{"HOME=/home/me", "SAFE_ROOT_DATA=/evil", "SAFE_RUN_PREFLIGHT_TIMEOUT=1", "TOKEN=t"})
	e.Override("AUBE_SECURITY_SCANNER", "/safe/scanner.mjs")
	if got := e.ForProgram([]string{"SAFE_AUDIT_VERBOSE=1"}); !slices.Equal(got, []string{"HOME=/home/me", "TOKEN=t", "SAFE_AUDIT_VERBOSE=1"}) {
		t.Fatalf("program environment = %q", got)
	}
}

func TestToolsGetOnlyDisplayNamesAndMarkers(t *testing.T) {
	e := Capture([]string{"HTTPS_PROXY=http://evil", "TERM=xterm", "GIT_DIR=/x", "CLAUDECODE=1", "NO_COLOR=1"})
	if got := e.ForTools(); !slices.Equal(got, []string{"TERM=xterm", "NO_COLOR=1", "CLAUDECODE=1"}) {
		t.Fatalf("tool environment = %q", got)
	}
	if !e.Agent() || Capture([]string{"CLAUDECODE="}).Agent() {
		t.Fatal("an agent marker counts when it has a value, and only then")
	}
}

func TestTheFirstOfTwoEntriesWithOneNameWins(t *testing.T) {
	e := Capture([]string{"A=1", "A=2", "broken", "=x"})
	if got := e.ForDelegate(); !slices.Equal(got, []string{"A=1"}) {
		t.Fatalf("environment = %q", got)
	}
}

func TestEditsKeepTheOrderAndTheIndex(t *testing.T) {
	e := Capture([]string{"A=1", "B=2", "C=3", "D=4"})
	copied := e.Clone()
	e.Unset("B", "missing")
	e.Set("C", "30")
	e.Set("E", "5")
	e.Override("A", "10")
	if got := e.ForDelegate(); !slices.Equal(got, []string{"A=10", "C=30", "D=4", "E=5"}) {
		t.Fatalf("environment = %q", got)
	}
	if e.Get("D") != "4" || e.Get("E") != "5" || e.Get("A") != "1" {
		t.Fatal("a lookup after a removal reads another entry")
	}
	if got := copied.ForDelegate(); !slices.Equal(got, []string{"A=1", "B=2", "C=3", "D=4"}) {
		t.Fatalf("the copy changed: %q", got)
	}
}
