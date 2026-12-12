package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/cidelta"
)

func TestCIDeltaCLIUsageAndErrors(t *testing.T) {
	t.Run("missing flags exits 2 with no stdout", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if got := run([]string{"ci-delta"}, strings.NewReader(""), &stdout, &stderr); got != 2 {
			t.Fatalf("exit = %d, want 2", got)
		}
		if stdout.Len() != 0 || !strings.Contains(stderr.String(), "usage: safe-core ci-delta") {
			t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
		}
	})

	t.Run("invalid evaluated-at exits 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		args := []string{
			"ci-delta",
			"--base", "a",
			"--head", "b",
			"--evaluated-at", "2026-01-08T12:00:00+02:00",
		}
		if got := run(args, strings.NewReader(""), &stdout, &stderr); got != 2 {
			t.Fatalf("exit = %d, want 2", got)
		}
		if stdout.Len() != 0 {
			t.Fatalf("stdout=%q", stdout.String())
		}
	})

	t.Run("duplicate flag exits 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		args := []string{
			"ci-delta",
			"--base", "a",
			"--base", "a2",
			"--head", "b",
			"--evaluated-at", "2026-01-08T12:00:00Z",
		}
		if got := run(args, strings.NewReader(""), &stdout, &stderr); got != 2 {
			t.Fatalf("exit = %d, want 2", got)
		}
	})

	t.Run("missing file exits 3 with redacted stderr and no stdout", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		args := []string{
			"ci-delta",
			"--base", filepath.Join(t.TempDir(), "token=SecretPathToken99"),
			"--head", filepath.Join(t.TempDir(), "head.json"),
			"--evaluated-at", "2026-01-08T12:00:00Z",
		}
		if got := run(args, strings.NewReader(""), &stdout, &stderr); got != 3 {
			t.Fatalf("exit = %d, want 3", got)
		}
		if stdout.Len() != 0 {
			t.Fatalf("stdout=%q", stdout.String())
		}
		if strings.Contains(stderr.String(), "SecretPathToken99") {
			t.Fatalf("stderr leaked secret: %q", stderr.String())
		}
	})

	t.Run("malformed evidence exits 3 with no stdout", func(t *testing.T) {
		dir := t.TempDir()
		badEv := filepath.Join(dir, "bad-evidence.json")
		if err := os.WriteFile(badEv, []byte(`{"schema_version":1,"fixed":["DEMO-001"]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		base := filepath.Join("..", "..", "internal", "cidelta", "testdata", "npm-v2-pmt", "before.json")
		head := filepath.Join("..", "..", "internal", "cidelta", "testdata", "npm-v2-pmt", "after.json")
		var stdout, stderr bytes.Buffer
		args := []string{
			"ci-delta",
			"--base", base,
			"--head", head,
			"--evaluated-at", "2026-01-08T12:00:00Z",
			"--evidence", badEv,
		}
		if got := run(args, strings.NewReader(""), &stdout, &stderr); got != 3 {
			t.Fatalf("exit = %d, want 3 (stderr=%q)", got, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Fatalf("stdout=%q", stdout.String())
		}
	})
}

func TestCIDeltaCLIEndToEndFixtures(t *testing.T) {
	fixtureRoot := filepath.Join("..", "..", "internal", "cidelta", "testdata")

	t.Run("npm v2 PMT with evidence", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		args := []string{
			"ci-delta",
			"--base", filepath.Join(fixtureRoot, "npm-v2-pmt", "before.json"),
			"--head", filepath.Join(fixtureRoot, "npm-v2-pmt", "after.json"),
			"--evaluated-at", "2026-01-08T12:00:00Z",
			"--evidence", filepath.Join(fixtureRoot, "npm-v2-pmt", "evidence.json"),
		}
		if got := run(args, strings.NewReader(""), &stdout, &stderr); got != 0 {
			t.Fatalf("exit = %d, stderr=%q", got, stderr.String())
		}
		var rep cidelta.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal stdout: %v", err)
		}
		if rep.Status != cidelta.StatusObserved || rep.Finding != cidelta.FindingClear || rep.Format != cidelta.FormatNPMv2 || len(rep.Introduced) != 2 {
			t.Fatalf("unexpected report: %+v", rep)
		}
	})

	t.Run("npm v2 without evidence reads unmeasured", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		args := []string{
			"ci-delta",
			"--base=" + filepath.Join(fixtureRoot, "npm-v2-pmt", "before.json"),
			"--head=" + filepath.Join(fixtureRoot, "npm-v2-pmt", "after.json"),
			"--evaluated-at=2026-01-08T12:00:00Z",
		}
		if got := run(args, strings.NewReader(""), &stdout, &stderr); got != 0 {
			t.Fatalf("exit = %d, stderr=%q", got, stderr.String())
		}
		var rep cidelta.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal stdout: %v", err)
		}
		if rep.Status != cidelta.StatusUnmeasured || rep.Evidence.Status != cidelta.EvidenceStatusMissing {
			t.Fatalf("unexpected report: status=%s ev=%+v", rep.Status, rep.Evidence)
		}
	})

	t.Run("composer with packages and packages-dev", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		args := []string{
			"ci-delta",
			"--format", "composer",
			"--base", filepath.Join(fixtureRoot, "composer", "before.lock"),
			"--head", filepath.Join(fixtureRoot, "composer", "after.lock"),
			"--evaluated-at", "2026-01-08T12:00:00Z",
			"--evidence", filepath.Join(fixtureRoot, "composer", "evidence-socket-unsupported.json"),
		}
		if got := run(args, strings.NewReader(""), &stdout, &stderr); got != 0 {
			t.Fatalf("exit = %d, stderr=%q", got, stderr.String())
		}
		var rep cidelta.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal stdout: %v", err)
		}
		if rep.Status != cidelta.StatusUnmeasured || rep.Format != cidelta.FormatComposer || len(rep.Introduced) != 2 {
			t.Fatalf("unexpected composer report: status=%s format=%s len=%d", rep.Status, rep.Format, len(rep.Introduced))
		}
	})

	t.Run("base-status missing requires no base file", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		args := []string{
			"ci-delta",
			"--base-status", "missing",
			"--head", filepath.Join(fixtureRoot, "npm-v2-pmt", "after.json"),
			"--evaluated-at", "2026-01-08T12:00:00Z",
		}
		if got := run(args, strings.NewReader(""), &stdout, &stderr); got != 0 {
			t.Fatalf("exit = %d, stderr=%q", got, stderr.String())
		}
		var rep cidelta.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal stdout: %v", err)
		}
		if rep.Status != cidelta.StatusUnmeasured || rep.BaseStatus != cidelta.BaseStatusMissing || len(rep.Introduced) != 0 {
			t.Fatalf("unexpected missing-base report: %+v", rep)
		}
	})
}
