// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/control"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestApprovedStorageGateUsesCurrentGuardAndDurableCost(t *testing.T) {
	p, parts, _, at := deploymentCostPartsFixture(t, 2592000)
	cost, err := parts.Review(p, 2592000, at)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := p.Review(at)
	guard := deletionGuardFixture(t)
	a, err := control.PrepareDeploymentStorageApproval(p, "op-1111111111111111", r.Account, r.Project, r.DocumentSHA256, cost, backupHash(cost), control.DeploymentStorageConsent{GuardPolicy: guard.Original, GuardSHA256: backupHash(guard.Original), RetainBootstrapBuckets: true, TrustGuardAdministrators: true}, at)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "guard-drift", "journal-drift", "expired", "canceled", "no-prerequisites"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			installIdentitySnapshotSDK(t, c, sdk, "none")
			body := string(guard.Original)
			if fault == "guard-drift" {
				body = `{}`
			}
			scriptResponse(t, sdk, "iam_policies_get_"+guard.PolicyID, body, 0)
			path, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0700); err != nil {
				t.Fatal(err)
			}
			directory, err := control.NewStateDirectory(path)
			if err != nil {
				t.Fatal(err)
			}
			g, err := newApprovedDeploymentStorageGate(c, a, parts, 2592000, directory)
			if err != nil {
				t.Fatal("gate construction", err)
			}
			if fault == "journal-drift" {
				if err := os.WriteFile(g.journal.path("review"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "expired" {
				c.clock = func() time.Time { return at.Add(time.Hour) }
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			// Original prerequisite reader has separate provider-level tests; exercise
			// this concrete gate's additional scope/guard/cost/persistence boundary here.
			prerequisites := deploymentBucketCreationPrerequisites{scope: a.Scope(), projectNumber: guard.ProjectNumber, observedAt: at, validUntil: at.Add(time.Minute), document: []byte(`{}`)}
			prerequisites.request.ResourceID = "audit"
			if fault == "no-prerequisites" {
				prerequisites = deploymentBucketCreationPrerequisites{}
			}
			receipt, until, err := g.RevalidateAuditCreation(ctx, a, prerequisites)
			if (err == nil) != (fault == "none") {
				t.Fatal(fault, err)
			}
			if err == nil && (len(receipt) == 0 || !at.Before(until)) {
				t.Fatal("empty admission")
			}
			if err != nil && (len(receipt) != 0 || !g.failed) {
				t.Fatal("failed admission reusable")
			}
		})
	}
}

func TestApprovedStorageFactoryRefusesIncompleteConfiguration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, contextValue := range []context.Context{nil, ctx, context.Background()} {
		value, err := createApprovedDeploymentStorage(contextValue, nil, sdkRuntime{}, control.DeploymentApproval{}, DeploymentCostComponents{}, 0, control.StateDirectory{}, control.BootstrapHolderV1{})
		if err == nil || len(value.JSON()) != 0 {
			t.Fatal("incomplete configuration reached execution")
		}
	}
}
