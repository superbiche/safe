package auditmachine

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The bytes of a program: a bundle takes no script and no cut file. This is
// an ELF header, one loaded segment, and a payload of its own.
func fixtureBytes(name string) string {
	payload := "fixture " + name
	var b bytes.Buffer
	b.WriteString("\x7fELF\x02\x01\x01" + strings.Repeat("\x00", 9))
	for _, field := range []any{
		uint16(elf.ET_EXEC), uint16(elf.EM_X86_64), uint32(1),
		uint64(0x400078), uint64(64), uint64(0), // entry, program headers, section headers
		uint32(0), uint16(64), uint16(56), uint16(1), uint16(64), uint16(0), uint16(0),
		uint32(elf.PT_LOAD), uint32(elf.PF_R | elf.PF_X), uint64(120), uint64(0x400078), uint64(0x400078),
		uint64(len(payload)), uint64(len(payload)), uint64(1),
	} {
		if err := binary.Write(&b, binary.LittleEndian, field); err != nil {
			panic(err)
		}
	}
	return b.String() + payload
}

// The same for macOS: a 64-bit Mach-O with one segment, and a universal file
// that holds it.
func fixtureMachO() string {
	const payload = "fixture"
	var b bytes.Buffer
	for _, field := range []any{
		uint32(macho.Magic64), uint32(macho.CpuArm64), uint32(0), uint32(macho.TypeExec),
		uint32(1), uint32(72), uint32(0), uint32(0), // commands, their size, flags
		uint32(macho.LoadCmdSegment64), uint32(72), [16]byte{'_', '_', 'T', 'E', 'X', 'T'},
		uint64(0x100000000), uint64(0x4000), uint64(104), uint64(len(payload)),
		uint32(5), uint32(5), uint32(0), uint32(0),
	} {
		if err := binary.Write(&b, binary.LittleEndian, field); err != nil {
			panic(err)
		}
	}
	return b.String() + payload
}

func fixtureUniversal() string {
	inner := fixtureMachO()
	var b bytes.Buffer
	for _, field := range []uint32{macho.MagicFat, 1, uint32(macho.CpuArm64), 0, 28, uint32(len(inner)), 0} {
		if err := binary.Write(&b, binary.BigEndian, field); err != nil {
			panic(err)
		}
	}
	return b.String() + inner
}

func fixtureTool(t *testing.T, dir, name string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(fixtureBytes(name)), 0700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestToolResolution(t *testing.T) {
	d := t.TempDir()
	system, caller, probe := d+"/system", d+"/caller\n", d+"/probe with spaces"
	list, err := os.ReadFile("../../share/tools.list")
	if err != nil {
		t.Fatal(err)
	}
	r := Resolver{System: system, Caller: caller, Dirs: []string{probe}}
	if r.Tools, err = ParseTools(string(list)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"node", "npm", "syft", "curl", "unknown"} {
		fixtureTool(t, system, name)
		fixtureTool(t, caller, name)
	}
	for name, want := range map[string]string{"node": caller + "/node", "npm": caller + "/npm", "curl": system + "/curl", "unknown": system + "/unknown", "syft": "", "../curl": ""} {
		if got := r.Resolve(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	p := fixtureTool(t, probe, "syft")
	if got := r.Resolve("syft"); got != p {
		t.Fatal(got)
	}
	if got := r.Detect().Path("syft"); got != system+"/syft" {
		t.Fatal(got)
	}
	cached := fixtureTool(t, d, "cached")
	r.Cached = Entry{"syft": &cached}
	if got := r.Resolve("syft"); got != cached {
		t.Fatal(got)
	}
	t.Chdir(d)
	for _, bad := range []string{"cached", d, d + "/absent"} {
		r.Cached["syft"] = &bad
		if got := r.Resolve("syft"); got != p {
			t.Fatal(got)
		}
	}
	fixtureTool(t, d, "npm")
	r.Caller = "/missing:\n"
	if got := r.Resolve("npm"); got != "" {
		t.Fatal(got)
	}
	r.Caller = "/missing:"
	if got := r.Resolve("npm"); got != "./npm" {
		t.Fatal(got)
	}
}

func TestAvailability(t *testing.T) {
	d := t.TempDir()
	fixtureTool(t, d, "syft")
	r := Resolver{System: "/absent", Caller: d, Tools: []Tool{
		{Name: "syft", Class: "probed"},
		{Name: "npm", Class: "delegate"},
		{Name: "node", Class: "project"},
		{Name: "cargo", Class: "delegate"},
		{Name: "git", Class: "plain", Package: "git-core", Debian: "git"},
	}}
	answers := []Delegate{{"npm", "3", ""}, {"node", "4", ""}, {"cargo", "0", "/tools/cargo"}}
	doc, err := r.Report(answers)
	if err != nil || len(doc.Tools) != 5 || doc.Tools[0].Present || !doc.Tools[3].Present || *doc.Tools[3].Path != "/tools/cargo" ||
		!reflect.DeepEqual(doc.Unrecorded, []string{"syft"}) || !reflect.DeepEqual(doc.Relative, []string{"npm"}) || !reflect.DeepEqual(doc.Unclassified, []string{"node"}) {
		t.Fatal(doc, err)
	}
	var out strings.Builder
	if err := doc.Render(&out, "relative", "hint", "unknown"); err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"MISSING (package: git-core, Debian: git)", "NOT LOOKED UP (relative)", "NOT CLASSIFIED (unknown)", "looked up on the caller's PATH: npm node cargo", "probe directories): syft"} {
		if !strings.Contains(out.String(), part) {
			t.Error(part, out.String())
		}
	}
	for _, bad := range [][]Delegate{answers[:2], answers[1:], append(answers, answers[0]), {{"npm", "127", ""}, answers[1], answers[2]}} {
		if _, err := r.Report(bad); err == nil {
			t.Error(bad)
		}
	}
	if got := Requirements([]string{"npm-audit", "cargo-audit", "npm", "composer-audit", "cargo-audit", ""}); !reflect.DeepEqual(got, []string{"npm", "cargo-audit", "composer"}) {
		t.Fatal(got)
	}
}

func TestTheProgramsOfAScannerAreNotTheCallers(t *testing.T) {
	d := t.TempDir()
	probe, caller := d+"/probe", d+"/caller"
	r := Resolver{System: "/absent", Caller: caller, Dirs: []string{probe}, Tools: []Tool{
		{Name: "socket", Class: "probed"}, {Name: "syft", Class: "probed"}, {Name: "grype", Class: "probed"}, {Name: "govulncheck", Class: "probed"}, {Name: "npm", Class: "delegate"},
	}}
	for name, text := range map[string]string{"socket": "#!/usr/bin/env -S safe-test-node --flag\n", "syft": "#!/usr/bin/env safe-test-node\n", "grype": "#!/bin/sh\n", "govulncheck": "\x7fELF"} {
		if err := os.WriteFile(fixtureTool(t, probe, name), []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if slices.Contains(r.ScannerDirs(), caller) {
		t.Error(r.ScannerDirs())
	}
	if got := r.Unfound(); len(got) != 0 {
		t.Errorf("nobody has it: %q", got)
	}
	fixtureTool(t, caller, "safe-test-node")
	if got := r.Unfound(); !slices.Equal(got, []string{"safe-test-node"}) {
		t.Errorf("%q", got)
	}
	fixtureTool(t, probe, "safe-test-node")
	if got := r.Unfound(); len(got) != 0 {
		t.Errorf("the operator has it: %q", got)
	}
}

func TestTheToolsListIsRead(t *testing.T) {
	tools, err := ParseTools("#comment\tdelegate\n\nnode\tproject\tnode\tnode\tuse\tself\t-") // no newline at the end
	if err != nil || len(tools) != 1 || tools[0].Name != "node" || tools[0].Class != "project" {
		t.Error(tools, err)
	}
	for _, bad := range []string{"", "#only a comment\n", "node\tproject\n", "node\tother\tn\tn\tuse\tself\t-\n", "node\tproject\tn\tn\tuse\tself\t-\nnode\tproject\tn\tn\tuse\tself\t-\n"} {
		if tools, err := ParseTools(bad); err == nil {
			t.Errorf("%q: %v", bad, tools)
		}
	}
}

// The mise that says what is installed is the operator's, though the gate
// takes the caller's.
func TestTheMiseOfAScanIsTheOperators(t *testing.T) {
	d := t.TempDir()
	for _, dir := range []string{"caller", "own", "system"} {
		if err := os.Mkdir(filepath.Join(d, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, dir, "mise"), nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r := Resolver{Tools: []Tool{{Name: "mise", Class: "delegate"}}, Caller: d + "/caller", Dirs: []string{d + "/own"}, System: d + "/system"}
	if got := r.Resolve("mise"); got != d+"/caller/mise" {
		t.Error(got)
	}
	if got := r.ManagementMise(); got != d+"/own/mise" {
		t.Error(got)
	}
	r.Dirs = nil
	if got := r.ManagementMise(); got != d+"/system/mise" {
		t.Error(got)
	}
}
