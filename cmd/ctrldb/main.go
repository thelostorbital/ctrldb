// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Command ctrldb is the command-mode entry point. This build renders and
// reviews WF-TEST-01 plans using explicit read-only evidence inputs; live
// apply is not authorized.
package main

import (
	"context"
	"os"
	"os/signal"
	"time"

	"github.com/thelostorbital/ctrldb/internal/cli"
)

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return cli.Run(os.Args[1:], os.Stdout, os.Stderr, cli.Environment{
		Context: ctx, Getenv: os.Getenv, HomeDir: os.UserHomeDir, Now: time.Now,
	}, cli.Providers{})
}
