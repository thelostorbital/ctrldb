// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func auditCreationRecordFixture(t *testing.T) (*ReadClient, string, control.DeploymentApproval, auditBucketSubmission, deploymentAuditCreationRecord) {
	t.Helper()
	c, sdk, approval, _, wire := deploymentControlAccessFixture(t)
	plan, err := provision.Parse(approval.PlanJSON())
	if err != nil {
		t.Fatal(err)
	}
	request, err := plan.AuditBucketRequest(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	target := sdkAuditBucketInsertTarget{Account: approval.Scope().Account, Project: request.Project, Body: request.Body}
	var body provisionedControlBucketBody
	if json.Unmarshal(request.Body, &body) != nil {
		t.Fatal("fixture body")
	}
	wire["name"] = body.Name
	created := fixedClock().Add(2 * time.Second)
	wire["timeCreated"], wire["updated"], wire["metageneration"] = created.Format(time.RFC3339Nano), created.Format(time.RFC3339Nano), "1"
	wire["softDeletePolicy"] = map[string]any{"retentionDurationSeconds": "0", "effectiveTime": created.Format(time.RFC3339Nano)}
	raw := backupBucketJSON(t, wire)
	submission, err := parseAuditBucketSubmission(raw, target, "123456789", fixedClock().Add(time.Second), fixedClock().Add(3*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	c.clock = func() time.Time { return fixedClock().Add(4 * time.Second) }
	scriptResponse(t, sdk, "storage_buckets_describe_gs:__"+submission.original.Identity.Name, string(raw), 0)
	proof, proofUntil, err := c.verifySubmittedAuditBucket(context.Background(), submission)
	if err != nil {
		t.Fatal(err)
	}
	intent := deploymentAuditIntentRecord{"DeploymentAuditBucketIntentV1", approval.JSON(), request, []byte(`{"syntheticAdmission":true}`), fixedClock(), fixedClock().Add(time.Minute)}
	response := deploymentAuditResponseRecord{"DeploymentAuditBucketResponseV1", approval.Scope().EnvelopeSHA256, raw, true, submission.dispatchedAt, submission.receivedAt}
	verification := deploymentAuditVerificationRecord{"DeploymentAuditBucketVerificationAttemptV1", proof, true, c.clock(), proofUntil}
	until := proofUntil
	if intent.ValidUntil.Before(until) {
		until = intent.ValidUntil
	}
	return c, sdk, approval, submission, deploymentAuditCreationRecord{"DeploymentAuditBucketCreationV1", approval.Scope(), marshalAuditCustody(t, intent), marshalAuditCustody(t, response), marshalAuditCustody(t, verification), until}
}

func marshalAuditCustody(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAuditCreationCustodyBindsControllerAndProviderRecords(t *testing.T) {
	_, _, approval, original, baseline := auditCreationRecordFixture(t)
	for _, fault := range []string{"none", "historical proof", "scope", "approval", "intent schema", "request", "retention review", "control schema", "admission", "intent deadline", "response schema", "response approval", "transport failed", "dispatch before intent", "received after deadline", "response replaced", "verification schema", "verification failed", "verification before response", "verification future", "creation deadline", "proof schema", "proof target", "proof response", "proof time", "proof hash", "proof project", "proof observations", "readback replacement", "unknown", "duplicate", "trailing", "nested duplicate", "expired approval"} {
		t.Run(fault, func(t *testing.T) {
			record := baseline
			var intent deploymentAuditIntentRecord
			var response deploymentAuditResponseRecord
			var verification deploymentAuditVerificationRecord
			var proof auditBucketCreationVerification
			if json.Unmarshal(record.Intent, &intent) != nil || json.Unmarshal(record.Response, &response) != nil || json.Unmarshal(record.Verification, &verification) != nil || json.Unmarshal(verification.Evidence, &proof) != nil {
				t.Fatal("fixture")
			}
			at := fixedClock().Add(5 * time.Second)
			switch fault {
			case "historical proof":
				at = fixedClock().Add(2 * time.Minute)
			case "scope":
				record.Scope.Project = "foreign-project"
			case "approval":
				intent.Approval = []byte(`{}`)
			case "intent schema":
				intent.Schema = "UnexpectedV1"
			case "request":
				intent.Request.Location = "europe-west1"
			case "retention review":
				intent.Request.RetentionAfterOwnership.RetentionSeconds = 0
			case "control schema":
				record.Schema = "DeploymentControlBucketCreationV1"
			case "admission":
				intent.Admission = []byte(`{`)
			case "intent deadline":
				intent.ValidUntil = intent.IntendedAt
			case "response schema":
				response.Schema = "UnexpectedV1"
			case "response approval":
				response.ApprovalSHA256 = "wrong"
			case "transport failed":
				response.TransportSucceeded = false
			case "dispatch before intent":
				response.DispatchedAt = intent.IntendedAt.Add(-time.Second)
			case "received after deadline":
				response.ReceivedAt = intent.ValidUntil
			case "response replaced":
				response.Response = bytes.ReplaceAll(response.Response, []byte(`1234567890123456`), []byte(`1234567890123457`))
			case "verification schema":
				verification.Schema = "UnexpectedV1"
			case "verification failed":
				verification.Succeeded = false
			case "verification before response":
				verification.ObservedAt = response.ReceivedAt.Add(-time.Second)
			case "verification future":
				verification.ObservedAt = at.Add(time.Second)
			case "creation deadline":
				record.ValidUntil = record.ValidUntil.Add(time.Second)
			case "proof schema":
				proof.Schema = "UnexpectedV1"
			case "proof target":
				proof.Target.Account = "foreign@example.invalid"
			case "proof response":
				proof.OriginalResponse = []byte(`{}`)
			case "proof time":
				proof.ReceivedAt = proof.ReceivedAt.Add(time.Second)
			case "proof hash":
				proof.SettingsSHA256 = "wrong"
			case "proof project":
				proof.ProjectNumber = "987654321"
			case "proof observations":
				proof.Observations = proof.Observations[:1]
			case "readback replacement":
				proof.Observations[1] = bytes.ReplaceAll(proof.Observations[1], []byte(`1234567890123456`), []byte(`1234567890123457`))
			case "expired approval":
				at = approval.ValidUntil()
			}
			record.Intent = marshalAuditCustody(t, intent)
			record.Response = marshalAuditCustody(t, response)
			verification.Evidence = marshalAuditCustody(t, proof)
			if fault == "nested duplicate" {
				verification.Evidence = append([]byte(`{"Schema":"AuditBucketCreationVerificationV1",`), verification.Evidence[1:]...)
			}
			record.Verification = marshalAuditCustody(t, verification)
			raw := marshalAuditCustody(t, record)
			switch fault {
			case "unknown":
				raw = append([]byte(`{"Unknown":true,`), raw[1:]...)
			case "duplicate":
				raw = append([]byte(`{"Schema":"DeploymentAuditBucketCreationV1",`), raw[1:]...)
			case "trailing":
				raw = append(raw, '\n')
			}
			submission, err := auditSubmissionFromCreation(raw, approval, at)
			if fault == "none" || fault == "historical proof" {
				if err != nil || !submission.valid() || submission.original != original.original || !bytes.Equal(submission.response, original.response) {
					t.Fatal("original custody lost", err)
				}
			} else if err == nil {
				t.Fatal("altered custody accepted")
			}
		})
	}
}

func TestCreatedAuditBucketRejectsMissingCustodyWithoutProviderCalls(t *testing.T) {
	c, sdk, approval, _, _ := auditCreationRecordFixture(t)
	before := len(commandLog(t, sdk))
	if _, err := c.observeCreatedAuditBucket(context.Background(), approval, control.DeploymentAuditBucketCreationEvidence{}); err == nil {
		t.Fatal("empty custody admitted")
	}
	if len(commandLog(t, sdk)) != before {
		t.Fatal("missing custody dispatched")
	}
}

func TestAuditCustodyHistoricalReadbackKeepsOriginalIdentityAndBoundedDeadline(t *testing.T) {
	c, sdk, approval, original, record := auditCreationRecordFixture(t)
	at := fixedClock().Add(2 * time.Minute)
	c.clock = func() time.Time { return at }
	c.evidenceTTL = 30 * time.Second
	submission, err := auditSubmissionFromCreation(marshalAuditCustody(t, record), approval, at)
	if err != nil {
		t.Fatal(err)
	}
	// Expired insertion proof cannot be reused as a fresh creation verification.
	before := len(commandLog(t, sdk))
	if _, _, err := c.verifySubmittedAuditBucket(context.Background(), submission); err == nil {
		t.Fatal("old insertion renewed")
	}
	if len(commandLog(t, sdk)) != before {
		t.Fatal("expired insertion dispatched")
	}
	until := at.Add(30 * time.Second)
	raw, gotUntil, err := c.verifyAuditBucketReadback(context.Background(), submission, until)
	if err != nil || !gotUntil.Equal(until) {
		t.Fatal(err)
	}
	var proof auditBucketCreationVerification
	if json.Unmarshal(raw, &proof) != nil || !bytes.Equal(proof.OriginalResponse, original.response) || proof.ReceivedAt != original.receivedAt || proof.DispatchedAt != original.dispatchedAt || len(proof.Observations) != 2 {
		t.Fatal("creation time or evidence changed")
	}
	before = len(commandLog(t, sdk))
	for _, bad := range []time.Time{at, at.Add(31 * time.Second), {}} {
		if _, _, err := c.verifyAuditBucketReadback(context.Background(), submission, bad); err == nil {
			t.Fatal("unbounded readback")
		}
	}
	if len(commandLog(t, sdk)) != before {
		t.Fatal("invalid deadline dispatched")
	}
}
