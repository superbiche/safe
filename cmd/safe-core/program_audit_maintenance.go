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
	"github.com/superbiche/safe/internal/sas/catalog"
	"github.com/superbiche/safe/internal/treescan"
)

func init() {
	for _, name := range []string{"sas", "relais"} {
		auditCommands[name] = func(h *host.Host, args []string) int {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
			defer stop()
			a := pkgaudit.New(h, auditEntry, pkgaudit.Peers{})
			runner := maintenance.Runner{
				Host: h, Blocked: a.LocalBlock, SocketDisabled: a.SocketDisabled,
				Origin: sas.Origin{
					Clock: time.Now,
					Signals: func(ctx context.Context, eco string, items []cidelta.IdentityReading) ([]cidelta.SignalReadings, error) {
						signals, err := a.SasSignals(ctx, eco, items)
						if err != nil {
							return nil, err
						}
						for i, grype := range treescan.SasGrype(ctx, h, items) {
							signals[i].Grype = grype
						}
						return signals, ctx.Err()
					},
					Lookup: func(ctx context.Context, eco string, t sas.Target, now time.Time) (sas.Artifact, error) {
						release, err := catalog.Lookup(ctx, catalog.Request{Ecosystem: eco, Name: t.Name, Version: t.Version}, now)
						return sas.Artifact(release), err
					},
				},
			}
			return a.Close(runner.Run(ctx, name, args))
		}
	}
}
