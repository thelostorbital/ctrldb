// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
)

type OperationRecordSummary struct {
	Name      string `json:"name"`
	Bytes     int    `json:"bytes"`
	SHA256    string `json:"sha256"`
	JSONState string `json:"jsonState"`
}

// OperationInspection describes historical local evidence, never current cloud
// state. Even a recorded terminal result grants no retry, release or deletion.
type OperationInspection struct {
	Schema              string                   `json:"schema"`
	OperationID         string                   `json:"operationId"`
	WorkflowID          string                   `json:"workflowId,omitempty"`
	Environment         string                   `json:"environment,omitempty"`
	Project             string                   `json:"project,omitempty"`
	ObservedAt          time.Time                `json:"observedAt"`
	State               string                   `json:"state"`
	ApprovalState       string                   `json:"approvalState"`
	RecordedOutcome     string                   `json:"recordedOutcome,omitempty"`
	Records             []OperationRecordSummary `json:"records"`
	UnattributedRecords int                      `json:"unattributedRecords"`
	IgnoredEntries      int                      `json:"ignoredEntries"`
	Gaps                []string                 `json:"gaps"`
	ProviderObserved    bool                     `json:"providerObserved"`
	ResumeAuthorized    bool                     `json:"resumeAuthorized"`
	ReleaseAuthorized   bool                     `json:"releaseAuthorized"`
	DeletionAuthorized  bool                     `json:"deletionAuthorized"`
}

func validInspectionJSON(raw []byte) bool {
	var object map[string]json.RawMessage
	return len(raw) > 0 && decodeVersionJSON(raw, &object) == nil && object != nil
}

// operationJournalBinding identifies hash-named journals through their original
// intent, never a substring search of arbitrary provider or secret data.
func operationJournalBinding(file operationSnapshotFile, operation string) bool {
	if !strings.HasSuffix(file.name, ".intent.json") {
		return false
	}
	if strings.HasPrefix(file.name, "deployment-lock-") {
		var intent struct {
			Schema                 string
			Target                 sdkDeploymentLockInsertTarget
			IntendedAt, ValidUntil time.Time
		}
		if decodeVersionJSON(file.data, &intent) != nil || intent.Schema != "DeploymentLockWriteIntentV1" || !intent.Target.valid() {
			return false
		}
		record, err := control.ParseLockRecordV2(intent.Target.Content)
		return err == nil && record.OperationID == operation
	}
	if strings.HasPrefix(file.name, "deployment-policy-") {
		var intent struct {
			Schema                 string
			Approval               json.RawMessage
			EstimatedRunMicros     int64
			Bucket, Object         string
			Content                []byte
			IntendedAt, ValidUntil time.Time
		}
		if decodeVersionJSON(file.data, &intent) != nil || intent.Schema != "DeploymentPolicyWriteIntentV1" {
			return false
		}
		approval, err := control.ParseDeploymentApproval(intent.Approval)
		return err == nil && approval.Scope().OperationID == operation
	}
	return false
}

// InspectOperation reads local records only. Approval expiry does not hide old
// evidence; malformed records are reported without rendering their contents.
func InspectOperation(ctx context.Context, directory control.StateDirectory, operation string, now time.Time) (OperationInspection, error) {
	if !storageOperationIDPattern.MatchString(operation) || now.IsZero() || ctx == nil || ctx.Err() != nil {
		return OperationInspection{}, errOperationInspection
	}
	snapshot, err := openOperationSnapshot(ctx, directory)
	if err != nil {
		return OperationInspection{}, err
	}
	defer snapshot.close()
	r := OperationInspection{Schema: "OperationInspectionV1", OperationID: operation, ObservedAt: now.UTC(), State: "incomplete", ApprovalState: "missing", Records: []OperationRecordSummary{}, IgnoredEntries: snapshot.ignored, Gaps: []string{"local evidence only; current lock, provider outcomes and quiescence were not observed", "do not retry, resume, delete resources or release a lock using this report"}}
	bound := map[string]bool{}
	for _, f := range snapshot.files {
		if operationJournalBinding(f, operation) {
			bound[strings.TrimSuffix(f.name, ".intent.json")] = true
		}
	}
	selected := map[string][]byte{}
	for _, f := range snapshot.files {
		prefix, _, _ := strings.Cut(f.name, ".")
		if !operationNameMatches(f.name, operation) && !bound[prefix] {
			r.UnattributedRecords++
			continue
		}
		selected[f.name] = f.data
		state := "syntax-valid-unverified"
		if !validInspectionJSON(f.data) {
			state = "invalid-or-incomplete"
			r.State = "invalid-evidence"
		}
		r.Records = append(r.Records, OperationRecordSummary{f.name, len(f.data), backupHash(f.data), state})
	}
	approvalRaw := selected["deployment-approval-"+operation+".json"]
	var approval control.DeploymentApproval
	if approvalRaw != nil {
		approval, err = control.ParseDeploymentApproval(approvalRaw)
		if err != nil || approval.Scope().OperationID != operation {
			r.ApprovalState, r.State = "invalid", "invalid-evidence"
		} else {
			r.WorkflowID, r.Environment, r.Project = approval.WorkflowID(), approval.Scope().Environment, approval.Scope().Project
			r.ApprovalState = "expired"
			if now.Before(approvedAt(approval)) {
				r.ApprovalState, r.State = "future", "invalid-evidence"
			} else if approval.ValidAt(now.UTC()) {
				r.ApprovalState = "current"
			}
		}
	}
	prefix := "deployment-storage-admission-" + operation
	if r.WorkflowID == domain.TeardownWorkflowID || r.WorkflowID == domain.RestoreWorkflowID || r.WorkflowID == domain.DiskGrowthWorkflowID {
		prefix = "deployment-operation-" + operation
	}
	terminal, hasTerminal := selected[prefix+".deployment-terminal-result.json"]
	intent, hasIntent := selected[prefix+".deployment-terminal-intent.json"]
	_, uncertain := selected[prefix+".deployment-terminal-uncertain.json"]
	if uncertain || (hasIntent && !hasTerminal) {
		if r.State != "invalid-evidence" {
			r.State = "release-uncertain"
		}
		r.Gaps = append(r.Gaps, "terminal intent or uncertainty exists without a conclusive local release; inspect the exact remote generation and lineage")
	} else if hasTerminal && r.State != "invalid-evidence" {
		if r.ApprovalState == "missing" || !hasIntent || !inspectTerminal(directory, approval, terminal, intent, now.UTC(), selected) {
			r.State = "invalid-evidence"
			r.Gaps = append(r.Gaps, "terminal evidence is missing, corrupt or inconsistent; preserve it for investigation")
		} else {
			r.State = "historical-terminal-recorded"
			var outcome struct{ Outcome string }
			_ = json.Unmarshal(terminal, &outcome)
			r.RecordedOutcome = outcome.Outcome
			if r.WorkflowID == domain.DiskGrowthWorkflowID {
				r.RecordedOutcome = "verified"
			}
			r.Gaps = append(r.Gaps, "historical completion record matches local intent; current ownership, service health and recovery remain unverified")
		}
	}
	if len(r.Records) == 0 || r.ApprovalState == "missing" {
		r.Gaps = append(r.Gaps, "missing local evidence does not prove that no cloud changes occurred")
	}
	if r.UnattributedRecords > 0 || r.IgnoredEntries > 0 {
		r.Gaps = append(r.Gaps, "additional entries were not attributed to this operation; inspect them privately before any closure decision")
	}
	if !snapshot.unchanged(ctx) {
		return OperationInspection{}, errOperationInspection
	}
	return r, nil
}

func inspectTerminal(dir control.StateDirectory, approval control.DeploymentApproval, terminal, intent []byte, now time.Time, records map[string][]byte) bool {
	if approval.WorkflowID() == domain.ProvisioningWorkflowID {
		r, err := readStatusRecords(dir, approval.Scope().OperationID, now)
		var i struct {
			Schema, OperationID, SessionSHA256 string
			Dependencies                       json.RawMessage
			RecordedAt                         time.Time
		}
		return err == nil && bytes.Equal(r.verify.approval.JSON(), approval.JSON()) && decodeVersionJSON(intent, &i) == nil && i.Schema == "DeploymentTerminalIntentV1" && i.OperationID == r.completion.OperationID && i.SessionSHA256 == r.completion.SessionSHA256 && bytes.Equal(i.Dependencies, r.completion.Dependencies) && !i.RecordedAt.Before(approvedAt(approval)) && !i.RecordedAt.After(r.completion.CompletedAt)
	}
	var i struct {
		Schema, OperationID, OutcomesSHA256 string
		RecordedAt                          time.Time
	}
	if decodeVersionJSON(intent, &i) != nil || i.Schema != "DeploymentTerminalIntentV1" || i.OperationID != approval.Scope().OperationID || !storageSHA256Pattern.MatchString(i.OutcomesSHA256) || i.RecordedAt.Before(approvedAt(approval)) || i.RecordedAt.After(now) {
		return false
	}
	var schema, operation, releasedHash string
	var released control.ProviderObjectDescriptorV1
	var completed time.Time
	var outcome []byte
	switch approval.WorkflowID() {
	case domain.TeardownWorkflowID:
		var c struct {
			Schema, OperationID, ReleasedSHA256 string
			Released                            control.ProviderObjectDescriptorV1
			Outcomes                            []TeardownOutcome
			CompletedAt                         time.Time
		}
		if decodeVersionJSON(terminal, &c) != nil || c.Schema != "DeploymentTeardownCompletionV1" {
			return false
		}
		review, err := approval.ReviewedTeardown()
		if err != nil || len(c.Outcomes) != len(review.Resources) {
			return false
		}
		for n, outcome := range c.Outcomes {
			expected := review.Resources[n]
			if outcome.Step != expected.Step || outcome.Kind != expected.Kind || outcome.Name != expected.Name || (outcome.State != "deleted" && outcome.State != "absent") {
				return false
			}
		}
		schema, operation, releasedHash, released, completed = c.Schema, c.OperationID, c.ReleasedSHA256, c.Released, c.CompletedAt
		outcome, _ = json.Marshal(c.Outcomes)
	case domain.DiskGrowthWorkflowID:
		var c deploymentDiskGrowthCompletionRecord
		if decodeVersionJSON(terminal, &c) != nil || c.Schema != "DeploymentDiskGrowthCompletionV1" || !inspectDiskGrowthOutcome(records, approval, c.Outcome, i.RecordedAt) {
			return false
		}
		schema, operation, releasedHash, released, completed = c.Schema, c.OperationID, c.ReleasedSHA256, c.Released, c.CompletedAt
		outcome, _ = json.Marshal(c.Outcome)
	case domain.RestoreWorkflowID:
		var c struct {
			Schema, OperationID, Outcome, ReleasedSHA256 string
			Released                                     control.ProviderObjectDescriptorV1
			Result                                       RestoreRehearsalResult
			CompletedAt                                  time.Time
		}
		if decodeVersionJSON(terminal, &c) != nil || c.Schema != "RestoreRehearsalCompletionV1" || (c.Outcome != "verified" && c.Outcome != "failed-cleaned") {
			return false
		}
		// The writer persists this result before setting the returned Released
		// flag. A successful rehearsal has exactly base and PITR receipts.
		if c.Result.Released || len(c.Result.Restores) > 2 || (c.Outcome == "verified" && len(c.Result.Restores) != 2) {
			return false
		}
		for _, outcome := range c.Result.Cleanup {
			if outcome.State != "deleted" && outcome.State != "absent" {
				return false
			}
		}
		schema, operation, releasedHash, released, completed = c.Schema, c.OperationID, c.ReleasedSHA256, c.Released, c.CompletedAt
		outcome, _ = json.Marshal(c.Result)
	default:
		return false
	}
	return schema != "" && operation == i.OperationID && storageSHA256Pattern.MatchString(releasedHash) && released.Generation > 0 && released.Size > 0 && !released.TimeCreated.IsZero() && !released.TimeCreated.After(completed) && !completed.Before(i.RecordedAt) && !completed.After(now) && backupHash(outcome) == i.OutcomesSHA256
}
