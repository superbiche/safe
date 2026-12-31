package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/maintenance"
	"github.com/superbiche/safe/internal/pkgaudit"
	"github.com/superbiche/safe/internal/sas"
	"github.com/superbiche/safe/internal/treescan"
)

func init() {
	for _, name := range []string{"sas", "relais"} {
		auditCommands[name] = func(h *host.Host, args []string) int {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
			defer stop()
			a := pkgaudit.New(h, auditEntry, pkgaudit.Peers{})
			localGrype := func(ctx context.Context, items []cidelta.IdentityReading) []cidelta.AdvisorySignal {
				return treescan.SasGrype(ctx, h, items)
			}
			runner := maintenance.Runner{
				Host: h, Blocked: a.LocalBlock, SocketDisabled: a.SocketDisabled,
				Prefetch: a.SasPrefetch, Grype: localGrype, CachedSocket: a.SasCachedSocket,
				Origin: sas.Origin{
					Clock:        time.Now,
					AliasBlocked: a.LocalBlock,
					Signals: func(ctx context.Context, eco string, items []cidelta.IdentityReading) ([]cidelta.SignalReadings, error) {
						signals, err := a.SasSignals(ctx, eco, items)
						if err != nil {
							return nil, err
						}
						for i, grype := range localGrype(ctx, items) {
							signals[i].Grype = grype
						}
						// Grype reports its own gaps. A scanner deadline must not
						// erase known OSV, Socket or blocklist findings. The origin
						// separately checks caller cancellation before publishing.
						return signals, nil
					},
				},
			}
			return a.Close(runner.Run(ctx, name, args))
		}
	}
}
