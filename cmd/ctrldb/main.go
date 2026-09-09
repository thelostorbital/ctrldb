// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Command ctrldb is the command-mode entry point. This build renders and
// reviews WF-TEST-01 plans; live apply is not authorized (M1-09b).
package main

import (
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr, cli.Environment{
		Getenv: os.Getenv, HomeDir: os.UserHomeDir, Now: time.Now,
	}, cli.Providers{}))
}
