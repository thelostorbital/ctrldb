// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

type auditOwnerGateProbe struct{ calls int }

func (g *auditOwnerGateProbe) RevalidateAuditCreation(context.Context, control.DeploymentApproval, deploymentBucketCreationPrerequisites) ([]byte, time.Time, error) {
	g.calls++
	return nil, time.Time{}, errAuditBucketInsert
}

func (g *auditOwnerGateProbe) RevalidateAuditOwner(context.Context, control.DeploymentApproval, control.DeploymentAuditBucketCreationEvidence, control.AuditObjectName, []byte) (deploymentAuditOwnerAccess, []byte, time.Time, error) {
	g.calls++
	return deploymentAuditOwnerAccess{}, nil, time.Time{}, errDeploymentAuditOwnerInsert
}

func TestAuditOwnerProviderRejectsMissingCustodyBeforeGateOrTransport(t *testing.T) {
	c, sdk, a, _, _ := auditCreationRecordFixture(t)
	python := filepath.Join(t.TempDir(), "python")
	marker := python + ".called"
	if err := os.WriteFile(python, []byte("#!/bin/sh\nprintf x > '"+marker+"'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(python)
	if err != nil {
		t.Fatal(err)
	}
	runtime := sdkRuntime{root: filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable)), python: python, pythonInfo: info}
	gate := &auditOwnerGateProbe{}
	count := len(commandLog(t, sdk))
	name, err := control.BootstrapOwnerObjectName(a.Scope().Environment, a.Scope().OperationID, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"missing-custody", "canceled", "nil-context", "insert-first", "verify-first", "refresh-without-election"} {
		t.Run(fault, func(t *testing.T) {
			p, err := newDeploymentAuditOwnerProvider(c, runtime, gate)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if fault == "nil-context" {
				ctx = nil
			}
			switch fault {
			case "refresh-without-election":
				p.state = "verified"
				if _, _, err := p.RevalidateElectedOwner(ctx, a, control.DeploymentAuditBucketCreationEvidence{}, control.DeploymentAuditOwnerEvidence{}); err == nil {
					t.Fatal("missing elected custody refreshed")
				}
			case "insert-first":
				if raw, err := p.InsertOwner(ctx, name, []byte(`{}`), []byte(`{}`)); err == nil || len(raw) > 0 {
					t.Fatal("insert before admission")
				}
			case "verify-first":
				if d, proof, until, err := p.VerifyOwner(ctx, name, []byte(`{}`), []byte(`{}`), c.clock(), c.clock()); err == nil || d.Generation != 0 || len(proof) > 0 || !until.IsZero() {
					t.Fatal("verification before insertion")
				}
			default:
				if raw, until, err := p.RevalidateOwner(ctx, a, control.DeploymentAuditBucketCreationEvidence{}, name, []byte(`{}`)); err == nil || len(raw) > 0 || !until.IsZero() {
					t.Fatal("missing custody admitted")
				}
			}
			if p.state != "failed" {
				t.Fatal("failure did not consume adapter")
			}
			if _, _, err := p.RevalidateOwner(context.Background(), a, control.DeploymentAuditBucketCreationEvidence{}, name, []byte(`{}`)); err == nil {
				t.Fatal("failed adapter reused")
			}
		})
	}
	// Even a caller in this package synthesizing an admission cannot bypass
	// opaque original creation custody at dispatch. This is not a happy-path
	// provider fixture or proof of the still-missing complete production gate.
	guard := deletionGuardFixture(t)
	policy, err := parseDeploymentDeletionGuard(guard.Original, guard, c.clock())
	if err != nil {
		t.Fatal(err)
	}
	guard.Original = policy
	_, _, _, bucket, _ := auditCreationRecordFixture(t)
	content, receipt := []byte(`{"synthetic":true}`), []byte(`{"receipt":true}`)
	for _, fault := range []string{"custody", "content", "receipt", "expired", "clock-regression", "concurrent"} {
		t.Run(fault, func(t *testing.T) {
			at := c.clock()
			p, err := newDeploymentAuditOwnerProvider(c, runtime, gate)
			if err != nil {
				t.Fatal(err)
			}
			p.state = "admitted"
			p.target = sdkDeploymentAuditOwnerInsertTarget{Approval: a, Bucket: bucket.original.Identity.Name, Object: name.String(), Content: content}
			p.access = deploymentAuditOwnerAccess{scope: a.Scope(), original: bucket.original, projectNumber: bucket.projectNumber, object: name.String(), contentSHA256: backupHash(content), guardSHA256: backupHash(policy), observedAt: at, validUntil: at.Add(time.Minute), document: receipt, guard: guard}
			p.last, p.until, p.admission = at, at.Add(time.Minute), receipt
			body, admission := content, receipt
			switch fault {
			case "content":
				body = []byte(`{}`)
			case "receipt":
				admission = []byte(`{}`)
			case "expired":
				p.until = at
			case "clock-regression":
				p.last = at.Add(time.Second)
			}
			run := func() {
				raw, err := p.InsertOwner(context.Background(), name, body, admission)
				if err == nil || len(raw) > 0 {
					t.Error("synthetic admission dispatched")
				}
			}
			if fault == "concurrent" {
				var wg sync.WaitGroup
				for range 2 {
					wg.Add(1)
					go func() { defer wg.Done(); run() }()
				}
				wg.Wait()
			} else {
				run()
			}
			if p.state != "failed" {
				t.Fatal("failed attempt reopened")
			}
		})
	}
	if gate.calls != 0 || len(commandLog(t, sdk)) != count {
		t.Fatal("invalid request reached gate or SDK")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("invalid request executed transport")
	}
	if _, err := newDeploymentAuditOwnerProvider(nil, runtime, gate); err == nil {
		t.Fatal("nil client")
	}
	if _, err := newDeploymentAuditOwnerProvider(c, sdkRuntime{}, gate); err == nil {
		t.Fatal("unpinned runtime")
	}
	if _, err := newDeploymentAuditOwnerProvider(c, runtime, nil); err == nil {
		t.Fatal("nil gate")
	}
	target := sdkDeploymentAuditOwnerInsertTarget{Approval: a, Bucket: bucket.original.Identity.Name, Object: name.String(), Content: content}
	if raw, err := c.boundary.insertDeploymentAuditOwner(context.Background(), runtime, target, c.clock()); err == nil || len(raw) > 0 {
		t.Fatal("transport accepted missing custody")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("closed transport was bypassed")
	}
}
