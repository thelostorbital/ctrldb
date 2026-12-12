// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"testing"
	"time"
)

func completeArgs(t *testing.T) []string {
	t.Helper()
	return []string{
		"--mode=test-wipe", "--project=example-project", "--account=ctrldb-test-wipe@example-project.iam.gserviceaccount.com",
		"--environment=disposable-test", "--control-bucket=example-project-ctrldb-state", "--max-lifetime-seconds=21600",
	}
}

func TestParseOptionsRequiresEveryExplicitValue(t *testing.T) {
	t.Parallel()
	if _, err := parseOptions(completeArgs(t), &bytes.Buffer{}); err != nil {
		t.Fatalf("complete options error = %v", err)
	}
	for index := range completeArgs(t) {
		args := completeArgs(t)
		args = append(args[:index], args[index+1:]...)
		if _, err := parseOptions(args, &bytes.Buffer{}); err == nil {
			t.Fatalf("dropping argument %d must fail", index)
		}
	}
	for name, args := range map[string][]string{
		"other mode":     append(completeArgs(t)[1:], "--mode=production-wipe"),
		"positional":     append(completeArgs(t), "ctrldb-test-run-0a1b-node"),
		"unknown flag":   append(completeArgs(t), "--execute-now"),
		"zero lifetime":  append(completeArgs(t), "--max-lifetime-seconds=0"),
		"ambient config": {"--mode=test-wipe"},
	} {
		if _, err := parseOptions(args, &bytes.Buffer{}); err == nil {
			t.Fatalf("%s must fail", name)
		}
	}
}

func TestRunRefusesBeforeAnyProcessWhenInputsAreInvalid(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--mode=test-wipe"}, &stdout, &stderr, time.Now); code != exitUsage {
		t.Fatalf("usage exit = %d", code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("no result may be emitted before planning: %s", stdout.String())
	}
}
