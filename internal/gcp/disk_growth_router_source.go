// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

type growthRouterTarget struct {
	submission routerSubmission
	operation  routerSubmissionWire
	router     []byte
	natName    string
}
type growthRouterPreparation struct {
	Schema       string
	Scope        control.DeploymentOwnershipScope
	Target       sdkRouterInsertTarget
	Dependencies json.RawMessage
	Permissions  routerPermissionsWire
	ValidUntil   time.Time
}
type growthRouterProof struct {
	Schema                            string
	Scope                             control.DeploymentOwnershipScope
	PreparationSHA256, ResponseSHA256 string
	Operation, Readback               json.RawMessage
	ObservedAt                        time.Time
}
type growthRouterReadback struct {
	Router, NATIPs, Dependencies json.RawMessage
	ProjectNumber                string
}

// Recover the original router incarnation from its successful insert and
// verified readback, sharing the original network custody used by the VM.
func (s *diskGrowthSource) originalRouter() (growthRouterTarget, error) {
	fail := func() (growthRouterTarget, error) { return growthRouterTarget{}, errDiskGrowthSource }
	if s == nil || !s.unchanged() {
		return fail()
	}
	requests, err := s.plan.NetworkRequests(approvedAt(s.approval))
	if err != nil {
		return fail()
	}
	var want provision.NetworkCreationRequest
	for _, r := range requests {
		if r.ResourceID == "router" {
			if want.ResourceID != "" {
				return fail()
			}
			want = r
		}
	}
	if want.Collection != "routers" || want.Project != s.inputs.Project || want.Region != s.inputs.Region {
		return fail()
	}
	prefix := "deployment-router-" + s.approval.Scope().OperationID + "-router"
	var intent, instance growthInstanceIntent
	var result growthCreationResult
	var attempt growthVerificationAttempt
	var verified growthCreationVerified
	if !s.read(prefix+".intent.json", &intent) || !s.read(prefix+".result.json", &result) || !s.read(prefix+".verification.json", &attempt) || !s.read(prefix+".verified.json", &verified) || !s.read("deployment-instance-"+s.approval.Scope().OperationID+"-instance.intent.json", &instance) {
		return fail()
	}
	if intent.Schema != "DeploymentRouterIntentV1" || intent.Scope != s.approval.Scope() || !sameGrowthRecord(intent.Request, want) || !diskInsertRequestID.MatchString(intent.RequestID) || !s.historicalOwner(intent.Ownership, intent.DispatchedAt) || !iamValidUTC(intent.AuthorizedUntil) || !intent.DispatchedAt.Before(intent.AuthorizedUntil) || intent.AuthorizedUntil.After(s.approval.ValidUntil()) || intent.PriorCreationSHA256 != "" || intent.DiskCreationSHA256 != "" || !bytes.Equal(intent.ParentCreation, instance.ParentCreation) || len(intent.ParentCreation) == 0 {
		return fail()
	}
	if result.Schema != "DeploymentRouterResultV1" || result.RequestID != intent.RequestID || !result.TransportSucceeded || !iamValidUTC(result.ReceivedAt) || result.ReceivedAt.Before(intent.DispatchedAt) || !result.ReceivedAt.Before(intent.AuthorizedUntil) || attempt.Schema != "DeploymentRouterVerificationAttemptV1" || attempt.RequestID != intent.RequestID || !attempt.Succeeded || !bytes.Equal(attempt.Evidence, verified.Proof) || !iamValidUTC(attempt.ObservedAt) || attempt.ObservedAt.Before(result.ReceivedAt) || attempt.ObservedAt.After(s.completion.CompletedAt) || attempt.ObservedAt.After(instance.DispatchedAt) || verified.Schema != "DeploymentRouterVerifiedV1" || verified.RequestID != intent.RequestID || !s.historicalOwner(verified.Ownership, attempt.ObservedAt) {
		return fail()
	}
	var prep growthRouterPreparation
	var proof growthRouterProof
	if !canonicalGrowthRecord(intent.Preparation, &prep) || prep.Schema != "DeploymentRouterPreparationV1" || prep.Scope != intent.Scope || !prep.Target.valid() || prep.Target.Account != s.inputs.Account || prep.Target.Project != want.Project || prep.Target.Region != want.Region || prep.Target.RequestID != intent.RequestID || !bytes.Equal(prep.Target.Body, want.Body) || prep.Target.NetworkID != s.instance.target.NetworkID || prep.Target.SubnetIDs[0] != s.instance.target.SubnetID || !iamValidUTC(prep.ValidUntil) || !intent.DispatchedAt.Before(prep.ValidUntil) || prep.ValidUntil.After(s.approval.ValidUntil()) || !canonicalGrowthRecord(verified.Proof, &proof) || proof.Schema != "DeploymentRouterVerifiedV1" || proof.Scope != intent.Scope || proof.PreparationSHA256 != backupHash(intent.Preparation) || proof.ResponseSHA256 != backupHash(result.Response) || !iamValidUTC(proof.ObservedAt) || proof.ObservedAt.Before(result.ReceivedAt) || proof.ObservedAt.After(attempt.ObservedAt) || !s.historicalVerificationOwner(verified.Ownership, proof.ObservedAt) {
		return fail()
	}
	submission, err := parseRouterSubmission(result.Response, prep.Target, intent.DispatchedAt, result.ReceivedAt)
	if err != nil {
		return fail()
	}
	completed, err := parseRouterSubmission(proof.Operation, prep.Target, intent.DispatchedAt, proof.ObservedAt)
	var first, op routerSubmissionWire
	if err != nil || completed.operationID != submission.operationID || completed.operationName != submission.operationName || completed.routerID != submission.routerID || completed.routerName != submission.routerName || json.Unmarshal(result.Response, &first) != nil || json.Unmarshal(proof.Operation, &op) != nil || op.Status != "DONE" || op.InsertTime != first.InsertTime || (!first.StartTime.IsZero() && first.StartTime != op.StartTime) || (!first.EndTime.IsZero() && first.EndTime != op.EndTime) {
		return fail()
	}
	var readback growthRouterReadback
	if !canonicalGrowthRecord(proof.Readback, &readback) || readback.ProjectNumber != s.number || !bytes.Equal(readback.Dependencies, prep.Dependencies) {
		return fail()
	}
	router, err := matchProvisionedRouter(readback.Router, submission, op)
	if err != nil || !bytes.Equal(router, readback.Router) {
		return fail()
	}
	var body provisionedRouterBody
	if json.Unmarshal(want.Body, &body) != nil || len(body.NATs) != 1 {
		return fail()
	}
	ips, err := parseRouterNATIPs(readback.NATIPs, body.NATs[0].Name)
	if err != nil || !bytes.Equal(ips, readback.NATIPs) || !s.unchanged() {
		return fail()
	}
	return growthRouterTarget{submission, op, router, body.NATs[0].Name}, nil
}
