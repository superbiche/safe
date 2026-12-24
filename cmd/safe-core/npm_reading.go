package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/gate/npmgate"
)

// npmReading is the hidden command the live oracles read the gate's npm
// reading through (tests/live/npm_option_oracle.sh, npm_abbrev_oracle.sh):
//
//	npm-reading dispatch                 the command and alias snapshot
//	npm-reading class|target             per stdin line, the class of a command word or of a canonical command
//	npm-reading parse [--options FILE]   per stdin line (an encoded vector), the positional arguments, the global modes and
//	                                     1 when the front door refuses an option value npm would trim, drop or replace
//	npm-reading front-door               per stdin line (an encoded vector), ok or the refusal
//
// A vector is encoded as tests/lib/npm-option-corpus.cjs does: members
// percent-encoded, comma separated, the empty string %00, the empty list %.
// --options reads the snapshot of one npm (scripts/npm-option-snapshot.cjs
// --one) in place of the shipped one.
func npmReading(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: safe-core npm-reading dispatch|class|target|parse|front-door")
		return 2
	}
	out := bufio.NewWriter(stdout)
	defer out.Flush()
	table := npmgate.Shipped()
	if len(args) == 3 && args[0] == "parse" && args[1] == "--options" {
		text, err := os.ReadFile(args[2])
		if err == nil {
			table, err = npmgate.ParseInstalled(string(text))
		}
		if err != nil {
			fmt.Fprintf(stderr, "safe-core npm-reading: %v\n", err)
			return 2
		}
	} else if len(args) != 1 {
		fmt.Fprintln(stderr, "safe-core npm-reading: unexpected arguments")
		return 2
	}
	if args[0] == "dispatch" {
		for _, c := range npmgate.Commands {
			fmt.Fprintf(out, "command\t%s\n", c)
		}
		for _, a := range npmgate.Aliases {
			fmt.Fprintf(out, "alias\t%s\t%s\n", a[0], a[1])
		}
		return 0
	}
	each := map[string]func(string) (string, bool){
		"class":  func(line string) (string, bool) { return string(npmgate.SubcommandClass(line)), true },
		"target": func(line string) (string, bool) { return string(npmgate.TargetClass(line)), true },
		"parse": func(line string) (string, bool) {
			vector, ok := decodeVector(line)
			if !ok {
				return "", false
			}
			r := table.Parse(vector, false)
			return fmt.Sprintf("%s\t%d\t%d\t%d", encodeVector(r.Remain), b2i(r.Global), b2i(r.LocationGlobal), b2i(len(r.Unstable) > 0)), true
		},
		"front-door": func(line string) (string, bool) {
			vector, ok := decodeVector(line)
			if !ok {
				return "", false
			}
			if refusal := table.FrontDoor(vector); refusal != nil {
				return refusal.Line, true
			}
			return "ok", true
		},
	}[args[0]]
	if each == nil {
		fmt.Fprintf(stderr, "safe-core npm-reading: unknown request %q\n", args[0])
		return 2
	}
	scanner := bufio.NewScanner(stdin)
	scanner.Buffer(make([]byte, 1<<20), 1<<24)
	for n := 1; scanner.Scan(); n++ {
		reply, ok := each(scanner.Text())
		if !ok {
			fmt.Fprintf(stderr, "safe-core npm-reading: line %d is not an encoded vector\n", n)
			return 2
		}
		fmt.Fprintln(out, reply)
	}
	if scanner.Err() != nil {
		fmt.Fprintf(stderr, "safe-core npm-reading: %v\n", scanner.Err())
		return 2
	}
	return 0
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func decodeVector(line string) ([]string, bool) {
	if line == "" || line == "%" {
		return []string{}, true
	}
	var vector []string
	for _, item := range strings.Split(line, ",") {
		if item == "%00" {
			vector = append(vector, "")
			continue
		}
		var b []byte
		for i := 0; i < len(item); i++ {
			if item[i] != '%' {
				b = append(b, item[i])
				continue
			}
			if i+2 >= len(item) {
				return nil, false
			}
			v, err := strconv.ParseUint(item[i+1:i+3], 16, 8)
			if err != nil {
				return nil, false
			}
			b = append(b, byte(v))
			i += 2
		}
		vector = append(vector, string(b))
	}
	return vector, true
}

func encodeVector(vector []string) string {
	if len(vector) == 0 {
		return "%"
	}
	items := make([]string, len(vector))
	for n, s := range vector {
		if s == "" {
			items[n] = "%00"
			continue
		}
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("_.:/@=+-", c) >= 0 {
				b.WriteByte(c)
			} else {
				fmt.Fprintf(&b, "%%%02x", c)
			}
		}
		items[n] = b.String()
	}
	return strings.Join(items, ",")
}
