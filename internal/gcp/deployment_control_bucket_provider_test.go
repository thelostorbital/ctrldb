// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestControlBucketProviderRejectsMissingElectionBeforeIO(t *testing.T) {
	c, sdk, a, _, _ := auditCreationRecordFixture(t)
	// Use the already discovered, pinned synthetic SDK; no caller can mint owner
	// custody from saved JSON or move this adapter directly to insertion.
	python := filepath.Join(t.TempDir(), "python")
	if err := os.WriteFile(python, []byte("#!/bin/sh\nexit 9\n"), 0700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(python)
	if err != nil {
		t.Fatal(err)
	}
	runtime := sdkRuntime{root: filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable)), python: python, pythonInfo: info}
	election, err := newDeploymentAuditOwnerProvider(c, runtime, &auditOwnerGateProbe{})
	if err != nil {
		t.Fatal(err)
	}
	before := len(commandLog(t, sdk))
	for _, fault := range []string{"missing-election", "insert-first", "verify-first", "nil-context", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			p, err := newDeploymentControlBucketProvider(election)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "nil-context" {
				ctx = nil
			}
			if fault == "canceled" {
				cancel()
			}
			switch fault {
			case "insert-first":
				if _, err = p.InsertControlBucket(ctx, provision.ControlBucketCreationRequest{}, []byte(`{}`)); err == nil {
					t.Fatal("insert without admission")
				}
			case "verify-first":
				if _, _, err = p.VerifyControlBucket(ctx, provision.ControlBucketCreationRequest{}, nil, nil, c.clock(), c.clock()); err == nil {
					t.Fatal("verify without original insertion")
				}
			default:
				if _, _, err = p.RevalidateControlBucket(ctx, a, control.DeploymentAuditBucketCreationEvidence{}, control.DeploymentAuditOwnerEvidence{}); err == nil {
					t.Fatal("missing custody admitted")
				}
			}
			if p.state != "failed" {
				t.Fatal("attempt reusable")
			}
			if _, _, err = p.RevalidateControlBucket(context.Background(), a, control.DeploymentAuditBucketCreationEvidence{}, control.DeploymentAuditOwnerEvidence{}); err == nil {
				t.Fatal("failed attempt reopened")
			}
		})
	}
	if len(commandLog(t, sdk)) != before {
		t.Fatal("rejected operation reached provider")
	}
	if _, err := newDeploymentControlBucketProvider(nil); err == nil {
		t.Fatal("missing election provider accepted")
	}
}
