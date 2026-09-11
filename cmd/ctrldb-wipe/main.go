// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Command ctrldb-wipe is the minimal WF-TEST-01 step T7 runtime executed by
// the Cloud Run job. It observes the configured project's inventory through
// the typed Run adapter, plans with the cleanup selector, records every
// decision, and issues only sealed deletions. Every input is an explicit flag
// from the job's fixed argv; nothing is inferred from the environment.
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
	runTimeout    = 8 * time.Minute
)

type options struct {
	mode           string
	project        string
	account        string
	maxLifetime    time.Duration
	gcloudPath     string
	searchPath     string
	home           string
	cloudSDKConfig string
	stateFile      string
	recordsFile    string
	historyFile    string
	recordDir      string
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
	set.DurationVar(&value.maxLifetime, "max-lifetime", 0, "age at which an owned run resource is expired")
	set.StringVar(&value.gcloudPath, "gcloud", "", "absolute path of the pinned gcloud executable")
	set.StringVar(&value.searchPath, "search-path", "", "PATH for the sealed gcloud process")
	set.StringVar(&value.home, "home", "", "HOME for the sealed gcloud process")
	set.StringVar(&value.cloudSDKConfig, "cloudsdk-config", "", "CLOUDSDK_CONFIG for the sealed gcloud process")
	set.StringVar(&value.stateFile, "state-file", "", "canonical HarnessStateV1 document")
	set.StringVar(&value.recordsFile, "lifetime-records-file", "", "durable run lifetime records document")
	set.StringVar(&value.historyFile, "history-file", "", "durable wipe history document")
	set.StringVar(&value.recordDir, "record-dir", "", "directory receiving create-only wipe records")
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
		"--project": value.project, "--account": value.account, "--gcloud": value.gcloudPath, "--search-path": value.searchPath,
		"--home": value.home, "--cloudsdk-config": value.cloudSDKConfig, "--state-file": value.stateFile,
		"--lifetime-records-file": value.recordsFile, "--history-file": value.historyFile, "--record-dir": value.recordDir,
	} {
		if field == "" {
			return options{}, errors.New(name + " is required")
		}
	}
	if value.maxLifetime <= 0 {
		return options{}, errors.New("--max-lifetime is required")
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
		GcloudPath: value.gcloudPath, SearchPath: value.searchPath, Home: value.home, CloudSDKConfig: value.cloudSDKConfig,
		Locale: "C.UTF-8", Account: value.account, Project: value.project, CommandTimeout: 2 * time.Minute, Clock: utcClock,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe:", err)
		return exitUsage
	}
	state, err := loadHarnessState(value.stateFile)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe:", err)
		return exitRefused
	}
	records, err := loadLifetimeRecords(value.recordsFile)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe:", err)
		return exitRefused
	}
	history, err := loadHistory(value.historyFile)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe:", err)
		return exitRefused
	}
	journal, err := newFileJournal(value.recordDir)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe:", err)
		return exitRefused
	}

	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	inventory, err := client.ObserveWipeInventory(ctx)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe: inventory:", err)
		return exitRefused
	}
	plan, err := cleanup.Plan(cleanup.PlanInput{
		Policy: cleanup.WipePolicy{ProjectID: value.project, MaxLifetime: value.maxLifetime},
		State:  state, Inventory: inventory, LifetimeRecords: records, History: history, Now: utcClock(),
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe: plan:", err)
		return exitRefused
	}
	result, err := cleanup.Execute(ctx, plan, journal, client.WipeDeleter(), utcClock)
	if encodeErr := json.NewEncoder(stdout).Encode(result); encodeErr != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe: result:", encodeErr)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb-wipe: execute:", err)
		return exitExecution
	}
	return exitSuccess
}
