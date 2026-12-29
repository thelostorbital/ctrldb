// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Reconstruct fictional creation envelopes for the source fixture's exact plan.
// No saved envelope is treated as current provider or mutation authority.
func growthInitialBucketRecords(t *testing.T, s *diskGrowthSource) {
	t.Helper()
	at := approvedAt(s.approval)
	sent, created, received, observed, until := at.Add(time.Second), at.Add(2*time.Second), at.Add(3*time.Second), at.Add(4*time.Second), at.Add(time.Minute)
	for _, kind := range []string{"control", "audit"} {
		controlRequest, err := s.plan.ControlBucketRequest(at)
		if err != nil {
			t.Fatal(err)
		}
		auditRequest, err := s.plan.AuditBucketRequest(at)
		if err != nil {
			t.Fatal(err)
		}
		body := controlRequest.Body
		if kind == "audit" {
			body = auditRequest.Body
		}
		var raw map[string]any
		if json.Unmarshal(body, &raw) != nil {
			t.Fatal("body")
		}
		raw["generation"], raw["metageneration"], raw["projectNumber"], raw["locationType"], raw["etag"] = "123", "1", s.number, "region", "YWJjZA=="
		raw["timeCreated"], raw["updated"] = created.Format(time.RFC3339Nano), created.Format(time.RFC3339Nano)
		raw["softDeletePolicy"].(map[string]any)["effectiveTime"] = created.Format(time.RFC3339Nano)
		response := growthSourceJSON(t, raw)
		if kind == "control" {
			target := sdkControlBucketInsertTarget{Account: s.inputs.Account, Project: s.inputs.Project, Body: body}
			submission, err := parseControlBucketSubmission(response, target, s.number, sent, received)
			if err != nil {
				t.Fatal("control response", err)
			}
			proof := controlBucketCreationVerification{"ControlBucketCreationVerificationV1", target, s.number, submission.settingsSHA256, sent, received, observed, until, response, [][]byte{response, response}}
			intent := deploymentControlIntentRecord{"DeploymentControlBucketIntentV1", s.approval.JSON(), controlRequest, []byte(`{"synthetic":true}`), at, until}
			result := deploymentControlResponseRecord{"DeploymentControlBucketResponseV1", s.approval.Scope().EnvelopeSHA256, response, true, sent, received}
			verified := deploymentControlVerificationRecord{"DeploymentControlBucketVerificationAttemptV1", growthSourceJSON(t, proof), true, observed, until}
			record := deploymentControlCreationRecord{"DeploymentControlBucketCreationV1", s.approval.Scope(), growthSourceJSON(t, intent), growthSourceJSON(t, result), growthSourceJSON(t, verified), until}
			growthSourceWrite(t, s.directory, "deployment-storage-admission-"+s.approval.Scope().OperationID+".creation.json", record)
		} else {
			target := sdkAuditBucketInsertTarget{Account: s.inputs.Account, Project: s.inputs.Project, Body: body}
			submission, err := parseAuditBucketSubmission(response, target, s.number, sent, received)
			if err != nil {
				t.Fatal("audit response", err)
			}
			proof := auditBucketCreationVerification{"AuditBucketCreationVerificationV1", target, s.number, submission.settingsSHA256, sent, received, observed, until, response, [][]byte{response, response}}
			intent := deploymentAuditIntentRecord{"DeploymentAuditBucketIntentV1", s.approval.JSON(), auditRequest, []byte(`{"synthetic":true}`), at, until}
			result := deploymentAuditResponseRecord{"DeploymentAuditBucketResponseV1", s.approval.Scope().EnvelopeSHA256, response, true, sent, received}
			verified := deploymentAuditVerificationRecord{"DeploymentAuditBucketVerificationAttemptV1", growthSourceJSON(t, proof), true, observed, until}
			record := deploymentAuditCreationRecord{"DeploymentAuditBucketCreationV1", s.approval.Scope(), growthSourceJSON(t, intent), growthSourceJSON(t, result), growthSourceJSON(t, verified), until}
			growthSourceWrite(t, s.directory, "deployment-audit-"+s.approval.Scope().OperationID+".verified.json", record)
		}
	}
}

func TestDiskGrowthBasisLoadsAllHistoryBeforeObservationDigests(t *testing.T) {
	source, recoveryOp, now := growthRecoveryFixture(t)
	growthRecoveryProtection(t, source)
	growthInitialBucketRecords(t, source)
	growthOriginalBootRecords(t, source)
	growthOriginalSecretRecords(t, source)
	growthOriginalRouterRecords(t, source)
	basis, err := readDiskGrowthBasis(source.directory, source.approval.Scope().OperationID, recoveryOp, now)
	if err != nil {
		t.Fatal(err)
	}
	if !basis.current(now) || basis.current(basis.recovery.validUntil) || len(basis.storage) != 4 || len(basis.secrets) != 6 || basis.router.submission.routerID == "" {
		t.Fatal("basis lifetime or storage")
	}
	// Every downstream historical re-read must preserve the already frozen digest.
	if _, err := basis.source.originalBackupConfiguration(); err != nil {
		t.Fatal(err)
	}
	if _, err := growthRetainedTargets(basis.source); err != nil {
		t.Fatal(err)
	}
	if _, err := basis.source.originalRouter(); err != nil {
		t.Fatal(err)
	}
	if _, err := basis.source.originalSecrets(); err != nil {
		t.Fatal(err)
	}
	if _, err := readDiskGrowthRecovery(basis.source, recoveryOp, now); err != nil {
		t.Fatal(err)
	}
	if !basis.current(now) {
		t.Fatal("later dependency read expanded source")
	}
	for _, part := range []string{"source", "recovery"} {
		t.Run(part, func(t *testing.T) {
			records := basis.source
			if part == "recovery" {
				records = basis.recovery.records
			}
			// A valid extra record still changes the evidence set; unchanged bytes alone
			// cannot permit a newly added dependency to escape the original digest.
			raw := growthSourceWrite(t, source.directory, "extra.json", struct{ Schema string }{"SyntheticExtraV1"})
			records.files["extra.json"] = raw
			if basis.current(now) {
				t.Fatal("expanded historical source accepted")
			}
			delete(records.files, "extra.json")
			if !basis.current(now) {
				t.Fatal("fixture restoration failed")
			}
		})
	}
	names := []string{
		"deployment-router-" + source.approval.Scope().OperationID + "-router.verified.json",
		"deployment-access-ca-" + source.approval.Scope().OperationID + "-access-ca.verified.json",
		"deployment-storage-admission-" + source.approval.Scope().OperationID + ".creation.json",
		"deployment-audit-" + source.approval.Scope().OperationID + ".verified.json",
		"deployment-dr-backup-deny-" + source.approval.Scope().OperationID + "-dr-backup-deny.verified.json",
		"deployment-operation-" + recoveryOp + ".deployment-terminal-result.json",
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(source.directory.Path(), name)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}()
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if basis.current(now) {
				t.Fatal("removed record retained custody")
			}
			if _, err := readDiskGrowthBasis(source.directory, source.approval.Scope().OperationID, recoveryOp, now); err == nil {
				t.Fatal("incomplete historical basis accepted")
			}
		})
	}
	if !basis.current(now) {
		t.Fatal("restored fixture invalid")
	}
}
