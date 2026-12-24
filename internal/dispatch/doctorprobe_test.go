package dispatch

import (
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/lane/npm"
)

// Doctor reads what its own readings print.
func TestDoctorReadings(t *testing.T) {
	h, stdout, _ := testHost(t, "PATH=/nowhere")
	if code := Doctor(gate.New(h), []string{trustProbe}); code != 0 {
		t.Fatal(code)
	}
	var trust npm.ManagerTrust
	if err := json.Unmarshal([]byte(stdout()), &trust); err != nil || !whole(trust) {
		t.Errorf("%v %s", err, stdout())
	}
	h, stdout, _ = testHost(t, "PATH=/nowhere")
	scratch := t.TempDir()
	t.Setenv("TMPDIR", os.Getenv("TMPDIR")) // the reading sets it for its own process
	if code := Doctor(gate.New(h), []string{laneProbe, scratch}); code != 0 {
		t.Fatal(code)
	}
	var reading npm.Readiness
	if err := json.Unmarshal([]byte(stdout()), &reading); err != nil || reading.State != "not_ready" || len(reading.Causes) == 0 {
		t.Errorf("%v %s", err, stdout())
	}
	if left, _ := os.ReadDir(scratch); len(left) != 0 {
		t.Errorf("left %v", left)
	}
	if code := Doctor(gate.New(h), []string{trustProbe, "more"}); code == 0 {
		t.Error("a reading took an argument it does not have")
	}
}

// Doctor's signal does not reach the group of the version manager, so the
// reading has to end it.
func TestStoppedReadingEndsTheManager(t *testing.T) {
	for _, reading := range [][]string{{trustProbe}, {laneProbe, t.TempDir()}} {
		dir := t.TempDir()
		program(t, dir+"/mise", "echo $$ > "+dir+"/pid.new; mv "+dir+"/pid.new "+dir+"/pid; exec sleep 60")
		program(t, dir+"/npm", "# mise-shim\nexit 1")
		t.Setenv("TMPDIR", os.Getenv("TMPDIR"))
		h, stdout, _ := testHost(t, "PATH="+dir+":/usr/bin")
		pid := make(chan int, 1)
		go func() {
			for range 1000 {
				if raw, err := os.ReadFile(dir + "/pid"); err == nil {
					n, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
					pid <- n
					syscall.Kill(os.Getpid(), syscall.SIGTERM)
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			pid <- 0
		}()
		code := Doctor(gate.New(h), reading)
		manager := <-pid
		if manager == 0 {
			t.Fatalf("%v: the manager was not asked (%d %s)", reading, code, stdout())
		}
		if code != 143 || stdout() != "" {
			t.Errorf("%v: %d %s", reading, code, stdout())
		}
		if err := syscall.Kill(manager, 0); !errors.Is(err, syscall.ESRCH) {
			syscall.Kill(manager, syscall.SIGKILL)
			t.Errorf("%v: the manager is still there", reading)
		}
	}
}
