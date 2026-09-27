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

func TestAuditBucketProviderRejectsInvalidInvocationBeforeIO(t *testing.T) {
	c, sdk, _, _, _ := auditCreationRecordFixture(t)
	python := filepath.Join(t.TempDir(), "python")
	if err := os.WriteFile(python, []byte("#!/bin/sh\nexit 9\n"), 0700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(python)
	if err != nil {
		t.Fatal(err)
	}
	runtime := sdkRuntime{root: filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable)), python: python, pythonInfo: info}
	gate := &auditOwnerGateProbe{}
	before := len(commandLog(t, sdk))
	for _, fault := range []string{"missing-approval", "nil-context", "canceled", "insert-first", "verify-first"} {
		t.Run(fault, func(t *testing.T) {
			p, err := newDeploymentAuditBucketProvider(c, runtime, gate)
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
				_, err = p.InsertAuditBucket(ctx, provision.AuditBucketCreationRequest{}, []byte(`{}`))
			case "verify-first":
				_, _, err = p.VerifyAuditBucket(ctx, provision.AuditBucketCreationRequest{}, nil, nil, c.clock(), c.clock())
			default:
				_, _, err = p.RevalidateAuditBucket(ctx, control.DeploymentApproval{})
			}
			if err == nil || p.state != "failed" {
				t.Fatal("invalid attempt accepted or reusable")
			}
			if _, _, err := p.RevalidateAuditBucket(context.Background(), control.DeploymentApproval{}); err == nil {
				t.Fatal("failed attempt reopened")
			}
		})
	}
	if gate.calls != 0 || len(commandLog(t, sdk)) != before {
		t.Fatal("invalid invocation reached admission or provider")
	}
	if _, err := newDeploymentAuditBucketProvider(nil, runtime, gate); err == nil {
		t.Fatal("nil client accepted")
	}
	if _, err := newDeploymentAuditBucketProvider(c, sdkRuntime{}, gate); err == nil {
		t.Fatal("unpinned SDK accepted")
	}
	if _, err := newDeploymentAuditBucketProvider(c, runtime, nil); err == nil {
		t.Fatal("missing gate accepted")
	}
}
