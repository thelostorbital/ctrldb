// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
)

func TestProvisioningLockUsesExistingV2SafetyInvariants(t *testing.T) {
	original := fixtureHeldLockV2(t)
	original.WorkflowID = domain.ProvisioningWorkflowID
	sealed, raw, err := SealLockRecordV2(original)
	if err != nil {
		t.Fatal(err)
	}
	read, err := ParseLockRecordV2(raw)
	if err != nil || read.WorkflowID != domain.ProvisioningWorkflowID || read.RecordSHA256 != sealed.RecordSHA256 {
		t.Fatal("production workflow lost in V2 readback", err)
	}
	for _, fault := range []string{"unknown workflow", "missing lineage", "missing holder", "missing acquisition", "wrong lease", "automations allowed", "reader", "released fields"} {
		t.Run(fault, func(t *testing.T) {
			candidate := original
			switch fault {
			case "unknown workflow":
				candidate.WorkflowID = "WF-UNREVIEWED-01"
			case "missing lineage":
				candidate.PlanDocumentSHA256 = ""
			case "missing holder":
				candidate.Holder = nil
			case "missing acquisition":
				candidate.AcquisitionID = ""
			case "wrong lease":
				altered := candidate.LeaseUntil.Add(time.Second)
				candidate.LeaseUntil = &altered
			case "automations allowed":
				candidate.ExcludesHostAutomations = false
			case "reader":
				candidate.Readers = []string{"another-reader"}
			case "released fields":
				candidate.State = LockStateReleased
			}
			if _, _, err := SealLockRecordV2(candidate); err == nil {
				t.Fatal("production lock bypassed existing invariant")
			}
		})
	}
}

func TestProvisioningWorkflowDoesNotBecomeHarnessEnvelope(t *testing.T) {
	envelope := fixtureEnvelopeV2(t)
	envelope.WorkflowID = domain.ProvisioningWorkflowID
	if _, _, err := SealBootstrapEnvelopeV2(envelope); err == nil {
		t.Fatal("production workflow admitted by test-harness envelope")
	}
}
