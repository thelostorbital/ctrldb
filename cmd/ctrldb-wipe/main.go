// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Command ctrldb-wipe is the minimal WF-TEST-01 step T7 runtime executed by
// the Cloud Run job. It observes the configured project's inventory through
// the typed Run adapter, plans with the cleanup selector, records every
// decision, and passes sealed selections to a deletion boundary which currently
// refuses all provider deletes. Empty first-run verification remains possible;
// a nonempty deletion plan fails with mutation not-occurred. Every input is an
// explicit flag from the job's fixed argv.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/isolation/cleanup"
)

const (
	exitSuccess   = 0
	exitUsage     = 2
	exitRefused   = 3
	exitExecution = 4
	runTimeout    = 170 * time.Second

	runtimeGcloudPath = "/usr/bin/gcloud"
	runtimeSearchPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	runtimeHome       = "/var/ctrldb-wipe"
	runtimeSDKConfig  = "/var/ctrldb-wipe/gcloud"
)

type options struct {
	mode          string
	project       string
	account       string
	environment   string
	controlBucket string
	maxLifetime   int64
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now))
}

func parseOptions(args []string, stderr io.Writer) (options, error) {
	var value options
	set := flag.NewFlagSet("ctrldb-wipe", flag.ContinueOnError)
	set.SetOutput(stderr)
	set.StringVar(&value.mode, "mode", "", "cleanup mode; must be test-wipe")
	set.StringVar(&value.project, "project", "", "explicit GCP project the wipe is pinned to")
	set.StringVar(&value.account, "account", "", "explicit service account gcloud must act as")
	set.StringVar(&value.environment, "environment", "", "explicit disposable harness environment")
	set.StringVar(&value.controlBucket, "control-bucket", "", "explicit control bucket containing typed wipe state")
	set.Int64Var(&value.maxLifetime, "max-lifetime-seconds", 0, "age in whole seconds at which an owned run resource is expired")
	if err := set.Parse(args); err != nil {
		return options{}, err
	}
	if set.NArg() != 0 {
		return options{}, errors.New("positional arguments are not accepted")
	}
	if value.mode != cleanup.ModeTestWipe {
		return options{}, errors.New("--mode must be test-wipe")
	}
	for name, field := range map[string]string{
		"--project": value.project, "--account": value.account, "--environment": value.environment, "--control-bucket": value.controlBucket,
	} {
		if field == "" {
			return options{}, errors.New(name + " is required")
		}
	}
	if value.maxLifetime < int64(cleanup.MinWipeLifetime/time.Second) || value.maxLifetime > int64(cleanup.MaxWipeLifetime/time.Second) {
		return options{}, errors.New("--max-lifetime-seconds is outside the supported range")
	}
	return value, nil
}

func run(args []string, stdout, stderr io.Writer, clock func() time.Time) int {
	value, err := parseOptions(args, stderr)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe:", err)
		return exitUsage
	}
	utcClock := func() time.Time { return clock().UTC() }
	client, err := gcp.NewRunClient(gcp.RunClientOptions{
		GcloudPath: runtimeGcloudPath, SearchPath: runtimeSearchPath, Home: runtimeHome, CloudSDKConfig: runtimeSDKConfig,
		Locale: "C.UTF-8", Account: value.account, Project: value.project, CommandTimeout: 2 * time.Minute, Clock: utcClock,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe:", err)
		return exitUsage
	}
	storageClient, err := gcp.NewStorageClient(gcp.StorageClientOptions{
		GcloudPath: runtimeGcloudPath, SearchPath: runtimeSearchPath, Home: runtimeHome, CloudSDKConfig: runtimeSDKConfig,
		Locale: "C.UTF-8", CommandTimeout: 2 * time.Minute, WorkDirectory: runtimeHome, Clock: utcClock,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe:", err)
		return exitUsage
	}
	store, err := gcp.NewWipeRuntimeStore(storageClient, gcp.WipeRuntimeStoreTarget{
		Account: value.account, Project: value.project, ControlBucket: value.controlBucket, Environment: value.environment,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe:", err)
		return exitUsage
	}

	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	state, err := store.LoadHarnessState(ctx)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe:", err)
		return exitRefused
	}
	history, err := store.LoadHistory(ctx)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe:", err)
		return exitRefused
	}
	inventory, err := client.ObserveWipeInventory(ctx)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe: inventory:", err)
		return exitRefused
	}
	records, err := store.LoadLifetimeRecords(ctx, inventory.ValidUntil)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe:", err)
		return exitRefused
	}
	plan, err := cleanup.Plan(cleanup.PlanInput{
		Policy: cleanup.WipePolicy{ProjectID: value.project, MaxLifetime: time.Duration(value.maxLifetime) * time.Second},
		State:  state, Inventory: inventory, LifetimeRecords: records, History: history, Now: utcClock(),
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe: plan:", err)
		return exitRefused
	}
	result, err := cleanup.Execute(ctx, plan, store, client.WipeDeleter(), utcClock)
	if encodeErr := json.NewEncoder(stdout).Encode(result); encodeErr != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe: result:", encodeErr)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe: execute:", err)
		return exitExecution
	}
	return exitSuccess
}
