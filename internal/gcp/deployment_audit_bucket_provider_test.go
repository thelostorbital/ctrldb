// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestAuditBucketProviderRejectsInvalidInvocationBeforeIO(t *testing.T) {
	c, sdk, _, _, _ := auditCreationRecordFixture(t)
	gate := &auditOwnerGateProbe{}
	before := len(commandLog(t, sdk))
	for _, fault := range []string{"missing-approval", "nil-context", "canceled", "insert-first", "verify-first"} {
		t.Run(fault, func(t *testing.T) {
			p, err := newDeploymentAuditBucketProvider(c, gate)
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
	if _, err := newDeploymentAuditBucketProvider(nil, gate); err == nil {
		t.Fatal("nil client accepted")
	}
	if _, err := newDeploymentAuditBucketProvider(c, nil); err == nil {
		t.Fatal("missing gate accepted")
	}
}
