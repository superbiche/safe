package host

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"
)

type stopped syscall.Signal

func (s stopped) Error() string { return "stopped by a signal: " + syscall.Signal(s).String() }

// asked is the terminal a question waits on, and stopping says that no question
// is worth waiting for any more.
var (
	asked    atomic.Pointer[os.File]
	stopping atomic.Bool
)

// Stoppable is a context that ends when this program is asked to stop, so
// that it ends what it started and cleans up. A question that waits for its
// answer ends too. release gives the signals back.
func Stoppable() (ctx context.Context, release func()) {
	ctx, cancel := context.WithCancelCause(context.Background())
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		select {
		case got := <-signals:
			cancel(stopped(got.(syscall.Signal)))
			stopping.Store(true)
			if tty := asked.Load(); tty != nil {
				tty.SetReadDeadline(time.Now())
			}
		case <-ctx.Done():
		}
	}()
	return ctx, func() {
		signal.Stop(signals)
		cancel(nil)
		stopping.Store(false)
	}
}

// Stopped is the status of a program that was asked to stop, and 0 for one
// that was not.
func Stopped(ctx context.Context) int {
	var got stopped
	if errors.As(context.Cause(ctx), &got) {
		return 128 + int(got)
	}
	return 0
}
