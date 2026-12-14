package auditfiles

import (
	"bufio"
	"io"
	"os"
	"strings"
	"testing"
)

func TestScratchOwnership(t *testing.T) {
	for _, mode := range []string{"eof", "protocol", "replaced", "broken pipe"} {
		t.Run(mode, func(t *testing.T) {
			d := t.TempDir()
			write(t, d+"/sentinel", "outside")
			in, request := io.Pipe()
			response, out := io.Pipe()
			defer response.Close()
			defer request.Close()
			done := make(chan error, 1)
			go func() {
				done <- Scratch(d, in, out)
				out.Close()
			}()
			reader := bufio.NewReader(response)
			receive := func() string {
				s, err := reader.ReadString(0)
				if err != nil {
					t.Fatal(err)
				}
				return strings.TrimSuffix(s, "\x00")
			}
			if receive() != "ready" {
				t.Fatal("handshake")
			}
			allocate := func() string {
				if _, err := io.WriteString(request, "+"); err != nil {
					t.Fatal(err)
				}
				dir := d + "/" + receive()
				info, err := os.Stat(dir)
				if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
					t.Fatalf("%v %v", info, err)
				}
				return dir
			}
			a, b := allocate(), allocate()
			if a == b {
				t.Fatal("duplicate")
			}
			if err := os.Symlink(d+"/sentinel", a+"/.hidden"); err != nil {
				t.Fatal(err)
			}
			write(t, b+"/data", "private")
			switch mode {
			case "replaced":
				if err := os.Rename(a, d+"/moved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(a, 0700); err != nil {
					t.Fatal(err)
				}
				write(t, a+"/new", "replacement")
			case "protocol":
				io.WriteString(request, "!")
			case "broken pipe":
				response.Close()
				io.WriteString(request, "+")
			}
			request.Close()
			if err := <-done; (err == nil) != (mode == "eof") {
				t.Fatalf("cleanup: %v", err)
			}
			if mode == "replaced" {
				if read(t, a+"/new") != "replacement" {
					t.Fatal("removed replacement")
				}
			} else if entries, err := os.ReadDir(d); err != nil || len(entries) != 1 {
				t.Fatalf("scratch remains %v %v", entries, err)
			}
			if _, err := os.Stat(b); !os.IsNotExist(err) || read(t, d+"/sentinel") != "outside" {
				t.Fatal("incorrect cleanup")
			}
		})
	}
}
