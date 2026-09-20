// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func permissionAPIResponse(t *testing.T, sdk, output string, exitCode int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(sdk, "responses"), 0o700); err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, "services_list", output, exitCode)
}

func TestPermissionContextObservesIdentityAndAPIWithoutInventory(t *testing.T) {
	read, sdk := testReadClient(t, "valid", 5*time.Second)
	permissionAPIResponse(t, sdk, `[{"config":{"name":"policytroubleshooter.googleapis.com"},"state":"ENABLED"}]`, 0)
	configuration := validHarnessConfiguration(t)
	proof, err := read.observePermissionContext(context.Background(), storageTestAccount, configuration)
	if err != nil || !proof.validFor(storageTestAccount, configuration, fixedClock()) {
		t.Fatal(proof, err)
	}
	commands, err := os.ReadFile(filepath.Join(sdk, "commands.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(commands)), "\n")
	if len(lines) != 5 {
		t.Fatalf("unexpected discovery calls: %s", commands)
	}
	for _, line := range lines {
		if strings.Contains(line, "compute ") || strings.Contains(line, "storage ") || strings.Contains(line, "iam ") {
			t.Fatalf("inventory request dispatched: %s", line)
		}
	}
	simulator := newIAMSimulator(t)
	request := testBootstrapProofRequest(t)
	seedOracle(simulator, bootstrapProofProbes(t, request))
	iam := testIAMClient(t, simulator)
	plan := storageFixturePlan(t)
	evidence, err := iam.proveBootstrapStepPermissionsWithContext(context.Background(), storageTestAccount, configuration, proof, plan, "t1-network")
	if err != nil || len(evidence.Grants) == 0 || simulator.mutations != 0 {
		t.Fatal(evidence, err)
	}
	if evidence.ValidUntil.After(proof.validUntil) {
		t.Fatal("identity observation deadline extended")
	}
}

func TestPermissionContextRejectsIdentityAPIAndClockFailures(t *testing.T) {
	for _, fault := range []string{"unsupported-version", "cross-account", "ambient-impersonation", "configuration-project-mismatch", "disabled API", "malformed API", "expired", "clock regression", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			read, sdk := testReadClient(t, fault, 5*time.Second)
			output := `[{"config":{"name":"policytroubleshooter.googleapis.com"},"state":"ENABLED"}]`
			if fault == "disabled API" {
				output = `[]`
			}
			if fault == "malformed API" {
				output = `[{"unexpected":true}]`
			}
			permissionAPIResponse(t, sdk, output, 0)
			ticks := 0
			read.clock = func() time.Time {
				ticks++
				now := fixedClock()
				if ticks > 1 && fault == "expired" {
					return now.Add(6 * time.Minute)
				}
				if ticks > 1 && fault == "clock regression" {
					return now.Add(-time.Second)
				}
				return now
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if _, err := read.observePermissionContext(ctx, storageTestAccount, validHarnessConfiguration(t)); err == nil {
				t.Fatal("invalid identity/API context admitted")
			}
		})
	}
}

func TestPermissionContextRefusesWrongScopeOrStalenessBeforeProbing(t *testing.T) {
	configuration := validHarnessConfiguration(t)
	baseline := permissionProofContext{account: storageTestAccount, project: storageTestProject, region: storageTestRegion, zone: "us-central1-a", version: "560.0.0", observedAt: fixedClock(), validUntil: fixedClock().Add(time.Minute), troubleshooterEnabled: true}
	plan := storageFixturePlan(t)
	for _, fault := range []string{"account", "project", "region", "zone", "version", "expired", "future", "long lifetime", "disabled API"} {
		t.Run(fault, func(t *testing.T) {
			proof := baseline
			switch fault {
			case "account":
				proof.account = "other@example.invalid"
			case "project":
				proof.project = "other-project"
			case "region":
				proof.region = "other-region"
			case "zone":
				proof.zone = "other-zone"
			case "version":
				proof.version = "unknown"
			case "expired":
				proof.validUntil = fixedClock()
			case "future":
				proof.observedAt = fixedClock().Add(time.Second)
			case "long lifetime":
				proof.validUntil = fixedClock().Add(time.Hour)
			case "disabled API":
				proof.troubleshooterEnabled = false
			}
			simulator := newIAMSimulator(t)
			client := testIAMClient(t, simulator)
			if _, err := client.proveBootstrapStepPermissionsWithContext(context.Background(), storageTestAccount, configuration, proof, plan, "t1-network"); err == nil || len(simulator.calls) != 0 {
				t.Fatal("invalid context reached provider", err)
			}
		})
	}
}
