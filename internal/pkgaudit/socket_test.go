package pkgaudit

import (
	"os"
	"strings"
	"testing"
	"time"
)

// socket installs a Socket tool that writes answer and notes each question.
func (d *desk) socket(answer string, more ...string) {
	d.t.Helper()
	d.write("answer.json", answer)
	script := "#!/bin/sh\necho \"$*\" >>'" + d.path("socket.log") + "'\n" + strings.Join(more, "\n") + "\ncat '" + d.path("answer.json") + "'\n"
	if err := os.Chmod(d.write("home/.local/bin/socket", script), 0o755); err != nil {
		d.t.Fatal(err)
	}
}

func (d *desk) socketQuestions() int { return strings.Count(d.read("socket.log"), "\n") }

func score(overall string, alerts ...string) string {
	return `{"ok":true,"data":{"self":{"purl":"pkg:npm/x","score":{"overall":` + overall + `},"alerts":[` + strings.Join(alerts, ",") + `]}},"account":"someone"}`
}

func alertOf(severity, category string) string {
	return `{"name":"n","severity":"` + severity + `","category":"` + category + `"}`
}

func TestTheClassOfAScore(t *testing.T) {
	for document, want := range map[string]string{
		score("90"): "clean", score("70"): "clean", score("69.9"): "low_score",
		score("90", alertOf("critical", "supplyChainRisk"), alertOf("critical", "new")): "malware",
		score("90", alertOf("critical", "vulnerability")):                               "critical_cve",
		score("90", alertOf("critical", "vulnerability"), alertOf("critical", "new")):   "unmapped",
		score("10", alertOf("high", "quality")):                                         "high",
		score("90", alertOf("middle", "supplyChainRisk"), alertOf("low", "license")):    "clean",
	} {
		result, err := parseEnvelope([]byte(document))
		if err != nil || result.class() != want {
			t.Errorf("%s: %v, want %s", document, err, want)
		}
	}
	for name, document := range map[string]string{
		"a severity nobody knows": score("90", alertOf("urgent", "x")), "no category": score("90", alertOf("low", "")),
		"a score that is text": score(`"90"`), "not ok": strings.Replace(score("90"), "true", "false", 1), "no alerts": `{"ok":true,"data":{"self":{"score":{"overall":90}}}}`,
		"two documents": score("90") + score("90"), "nothing": "",
		"repeated alerts": `{"ok":true,"data":{"self":{"score":{"overall":90},"alerts":[` + alertOf("critical", "supplyChainRisk") + `],"alerts":[]}}}`,
	} {
		if result, err := parseEnvelope([]byte(document)); err == nil {
			t.Errorf("%s: %s", name, result.class())
		}
	}
}

const always = `{"install":{"cooldown_days":0,"socket":{"mode":"always"}}}`

func (d *desk) entry() (string, string) {
	d.t.Helper()
	file := d.scores().dir + "/" + cacheIdentity{"npm", "fine", "1.0.0"}.key() + ".json"
	raw, err := os.ReadFile(file)
	if err != nil {
		d.t.Fatal(err)
	}
	return file, string(raw)
}

func TestAStoredScoreHoldsNothingOfTheAccount(t *testing.T) {
	d := newDesk(t)
	d.configure(always)
	d.socket(score("90", `{"name":"n","severity":"low","category":"license","props":{"seenBy":"someone@example.com"}}`))
	for range 2 {
		if code, errOut := d.gateNpm("fine@1.0.0"); code != exitGO {
			t.Fatalf("exit %d\n%s", code, errOut)
		}
	}
	if n := d.socketQuestions(); n != 1 {
		t.Errorf("asked %d times", n)
	}
	if _, stored := d.entry(); strings.Contains(stored, "someone") {
		t.Errorf("the entry is %s", stored)
	}
	for _, kept := range []string{d.read("data/audit/audit-log.jsonl"), d.read("out"), d.read("err")} {
		if strings.Contains(kept, "someone") {
			t.Errorf("the account is in %s", kept)
		}
	}
}

func TestOnlyAValidEntryOfTheRightAgeAnswers(t *testing.T) {
	d := newDesk(t)
	d.configure(always)
	d.socket(score("90"))
	d.gateNpm("fine@1.0.0")
	file, stored := d.entry()
	asks := func(name, entry string, want int) {
		t.Helper()
		d.write("socket.log", "")
		if err := os.WriteFile(file, []byte(entry), 0o600); err != nil {
			t.Fatal(err)
		}
		if d.readSocket("npm", "fine", "1.0.0", 0); d.socketQuestions() != want {
			t.Errorf("%s: asked %d times", name, d.socketQuestions())
		}
	}
	if !strings.Contains(stored, `1798113600`) {
		t.Fatalf("entry %s", stored)
	}
	asks("as it was written", stored, 0)
	for name, entry := range map[string]string{
		"another identity": strings.Replace(stored, "fine", "other", 1), "another schema": strings.Replace(stored, `"schema": 1`, `"schema": 2`, 1),
		"cut short": stored[:len(stored)/2], "an unknown severity": strings.Replace(stored, `"alerts": []`, `"alerts": [`+alertOf("urgent", "x")+`]`, 1),
		"from the future": strings.Replace(stored, "1798113600", "1798200000", 1), "too old": strings.Replace(stored, "1798113600", "1797000000", 1),
		"repeated alerts": strings.Replace(stored, `"alerts": []`, `"alerts": [`+alertOf("critical", "supplyChainRisk")+`], "alerts": []`, 1),
	} {
		if entry == stored {
			t.Fatalf("%s: the entry did not change: %s", name, stored)
		}
		asks(name, entry, 1)
	}
}

func TestASharedScoreWarnsAndNeverClears(t *testing.T) {
	const shared = `,"cache_dir":"SHARED"`
	clean, bad := score("90"), score("90", alertOf("critical", "supplyChainRisk"))
	for _, one := range []struct {
		name, foreign, answer, mode string
		want, asked                 int
	}{
		{"a clean one is not evidence", clean, bad, "always", exitBlock, 1},
		{"a clean one does not end the question", clean, clean, "auto", exitConsent, 0},
		{"a bad one blocks when nobody was asked", bad, clean, "auto", exitBlock, 0},
		{"this machine's own reading wins", bad, clean, "always", exitGO, 1},
		{"a bad one blocks when Socket is out", bad, "<html>", "always", exitBlock, 1},
	} {
		d := newDesk(t)
		config := strings.Replace(`{"install":{"cooldown_days":0,"socket":{"mode":"`+one.mode+`"`+shared+`}}}`, "SHARED", d.path("shared"), 1)
		// Another machine writes an entry: this one has no note of it.
		d.configure(strings.Replace(config, one.mode, "always", 1))
		d.socket(one.foreign)
		if code, errOut := d.gateNpm("fine@1.0.0"); code != exitGO && code != exitBlock {
			t.Fatalf("exit %d\n%s", code, errOut)
		}
		if err := os.RemoveAll(d.path("cache/socket-own")); err != nil {
			t.Fatal(err)
		}
		d.write("socket.log", "")
		d.configure(config)
		d.socket(one.answer)
		code, errOut := d.gateNpm("fine@1.0.0")
		if code != one.want || d.socketQuestions() != one.asked {
			t.Errorf("%s: exit %d, asked %d times\n%s", one.name, code, d.socketQuestions(), errOut)
		}
	}
	d := newDesk(t)
	d.configure(strings.Replace(`{"install":{"cooldown_days":0,"socket":{"mode":"always","cache_dir":"SHARED"}}}`, "SHARED", d.path("shared"), 1))
	d.socket(clean)
	d.gateNpm("fine@1.0.0")
	if d.gateNpm("fine@1.0.0"); d.socketQuestions() != 1 {
		t.Error("an entry this machine wrote in a shared directory does not answer")
	}
	// A stranger can write an entry of the same identity over ours.
	file, stored := d.entry()
	os.WriteFile(file, []byte(strings.Replace(stored, "90", "99", 1)), 0o600) //nolint:errcheck
	if d.gateNpm("fine@1.0.0"); d.socketQuestions() != 2 {
		t.Error("an entry somebody changed answers as ours")
	}
}

func TestARelativeCacheDirectoryIsRefused(t *testing.T) {
	d := newDesk(t)
	for dir, want := range map[string]string{
		"shared": d.path("cache/socket"), "./x": d.path("cache/socket"), `/a\nb`: d.path("cache/socket"),
		"~/x": d.path("home/x"), "/srv/x": "/srv/x",
	} {
		d.configure(`{"install":{"socket":{"cache_dir":"` + dir + `"}}}`)
		if got := d.scores(); got.dir != want || (got.witness == "") != (want == d.path("cache/socket")) {
			t.Errorf("%s: %+v", dir, got)
		}
	}
}

func TestAFailureOfSocketIsOneOfOurOwnWords(t *testing.T) {
	d := newDesk(t)
	d.configure(always)
	for said, want := range map[string]string{
		"Too Many Requests: token of someone": "rate_limited", "Error 401 for someone": "auth", "Not Found someone": "not_found", "someone is lost": "error",
	} {
		d.socket("", "echo '"+said+"' >&2; exit 1")
		reading := d.askSocket("npm", "fine@1.0.0", 30)
		if reading.Reason != want || strings.Contains(reading.Note, "someone") {
			t.Errorf("%s: %+v", said, reading)
		}
	}
	d.socket("", "sleep 60")
	start := time.Now()
	if reading := d.askSocket("npm", "fine@1.0.0", 1); !reading.Timeout || time.Since(start) > 30*time.Second {
		t.Errorf("a tool that hangs: %+v after %s", reading, time.Since(start))
	}
	d.socket(score("90"), "printf 'not json '")
	if reading := d.askSocket("npm", "fine@1.0.0", 30); reading.Reason != "malformed" {
		t.Errorf("text before the answer: %+v", reading)
	}
}

func TestSocketNamesAnEcosystemAsAPackageURLDoes(t *testing.T) {
	for ecosystem, want := range map[string]string{"npm": "npm", "pip": "pypi", "cargo": "cargo", "go": "golang", "composer": "composer"} {
		if got := purlType(ecosystemName(ecosystem)); got != want {
			t.Errorf("%s: %s, want %s", ecosystem, got, want)
		}
	}
}
