// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

var errVMMaintenancePreview = errors.New("original VM maintenance preview needs current priced, provider and authenticated host evidence")

var errVMMaintenanceConsent = errors.New("original VM maintenance approval needs the unchanged current preview and exact consent")

type OriginalVMMaintenancePreviewOptions struct {
	Directory                                                            control.StateDirectory
	Account, Project, ApplyOperationID, RecoveryOperationID, OperationID string
	Action                                                               string
	WorkloadJSON                                                         []byte
	// HostAccess issues the short-lived host credential. The preview calls it
	// once, after the slow priced and recovery reads and just before the
	// compute and authenticated host reads, so the credential's few minutes
	// cover only the host work (live timings: the provider reads alone took
	// over five minutes, longer than the credential lives).
	HostAccess func(context.Context) (hosttransport.Request, error)
}

// The result is inspectable consent material, not an approval, owner or host
// command. The short evidence expiry is distinct from the reviewed cost and
// downtime consent expiry; execution must independently repeat every read.
type OriginalVMMaintenancePreview struct {
	review        provision.VMMaintenanceReview
	document      []byte
	evidence      []byte
	cost          originalVMMaintenanceCost
	evidenceUntil time.Time
}

type vmMaintenancePreviewEvidence struct {
	Schema, ReviewSHA256, DraftSHA256, SourceSHA256, RecoveryRecordsSHA256                          string
	ResourceObservationSHA256, ServiceEvidenceSHA256, RunningForecastSHA256, RetainedForecastSHA256 string
	ResourceObservation                                                                             json.RawMessage
	ObservedAt, ValidUntil                                                                          time.Time
}

func (v OriginalVMMaintenancePreview) JSON() []byte                 { return bytes.Clone(v.document) }
func (v OriginalVMMaintenancePreview) EvidenceJSON() []byte         { return bytes.Clone(v.evidence) }
func (v OriginalVMMaintenancePreview) RunningForecastJSON() []byte  { return v.cost.RunningJSON() }
func (v OriginalVMMaintenancePreview) RetainedForecastJSON() []byte { return v.cost.RetainedJSON() }

// PrepareApproval binds the operator's exact reviewed digest to this still
// current preview. The caller obtains explicit consent and supplies its digest;
// this method creates neither an owner nor execution authority.
func (v OriginalVMMaintenancePreview) PrepareApproval(operation, account, approvedHash, environment string, at time.Time) (control.DeploymentApproval, error) {
	fail := func() (control.DeploymentApproval, error) {
		return control.DeploymentApproval{}, errVMMaintenanceConsent
	}
	now := time.Now().UTC()
	if at.IsZero() || at.Location() != time.UTC || at.After(now) || !now.Before(v.evidenceUntil) ||
		len(v.document) == 0 || len(v.evidence) == 0 || len(v.cost.running) == 0 || len(v.cost.retained) == 0 {
		return fail()
	}
	review, err := provision.ParseVMMaintenanceReview(v.document)
	retainedReview, marshalErr := json.Marshal(v.review)
	if err != nil || marshalErr != nil || !review.ValidAt(now) || !review.ValidAt(at) || !bytes.Equal(v.document, retainedReview) {
		return fail()
	}
	digest, err := review.SHA256()
	if err != nil || digest != approvedHash || operation != review.OperationID || account != review.Account || environment != review.Environment ||
		review.Cost != v.cost.cost || review.Cost.RunningForecastSHA256 != backupHash(v.cost.running) ||
		review.Cost.RetainedForecastSHA256 != backupHash(v.cost.retained) {
		return fail()
	}
	var evidence vmMaintenancePreviewEvidence
	if json.Unmarshal(v.evidence, &evidence) != nil {
		return fail()
	}
	canonical, err := json.Marshal(evidence)
	if err != nil || !bytes.Equal(canonical, v.evidence) || evidence.Schema != "OriginalVMMaintenancePreviewEvidenceV1" ||
		evidence.ReviewSHA256 != digest || evidence.ResourceObservationSHA256 != review.ResourceObservationSHA256 ||
		evidence.ServiceEvidenceSHA256 != review.ServiceEvidenceSHA256 ||
		evidence.RunningForecastSHA256 != review.Cost.RunningForecastSHA256 || evidence.RetainedForecastSHA256 != review.Cost.RetainedForecastSHA256 ||
		evidence.ResourceObservationSHA256 != backupHash(evidence.ResourceObservation) ||
		!evidence.ObservedAt.Equal(review.CreatedAt) || !evidence.ValidUntil.Equal(v.evidenceUntil) || evidence.ValidUntil.After(review.ValidUntil) ||
		evidence.ValidUntil.After(review.Cost.ValidUntil) || at.Before(evidence.ObservedAt) || !at.Before(evidence.ValidUntil) ||
		!now.Before(evidence.ValidUntil) || evidence.ObservedAt.After(now) || !storageSHA256Pattern.MatchString(evidence.SourceSHA256) ||
		evidence.SourceSHA256 != v.cost.sourceSHA || !storageSHA256Pattern.MatchString(evidence.RecoveryRecordsSHA256) {
		return fail()
	}
	draft := review
	draft.ServiceEvidenceSHA256 = originalMaintenancePreviewHash
	draft.ResourceObservationSHA256 = originalMaintenancePreviewHash
	draftDigest, err := draft.SHA256()
	if err != nil || draftDigest != evidence.DraftSHA256 {
		return fail()
	}
	a, err := control.PrepareVMMaintenanceApproval(v.document, operation, account, approvedHash, environment, at)
	if err != nil {
		return fail()
	}
	return a, nil
}

type vmMaintenancePreviewReads struct {
	recovery func(context.Context, *originalVMMaintenanceHistory) (originalVMMaintenanceRecovery, error)
	// host obtains host access after recovery and before compute.
	host       func(context.Context) error
	compute    func(context.Context, *originalVMMaintenanceHistory) (originalVMMaintenanceCompute, error)
	quiescence func(context.Context, *diskGrowthBasis) (originalVMMaintenanceQuiescence, error)
}

func observeOriginalVMMaintenancePreview(ctx context.Context, b *diskGrowthBasis, operation, action string, cost originalVMMaintenanceCost, clock func() time.Time, ttl time.Duration, reads vmMaintenancePreviewReads) (OriginalVMMaintenancePreview, error) {
	fail := func() (OriginalVMMaintenancePreview, error) {
		return OriginalVMMaintenancePreview{}, errVMMaintenancePreview
	}
	if ctx == nil || ctx.Err() != nil || b == nil || clock == nil || ttl <= 0 || ttl > observation.MaxEvidenceLifetime ||
		reads.recovery == nil || reads.host == nil || reads.compute == nil || reads.quiescence == nil {
		return fail()
	}
	started := clock().UTC()
	draft, err := prepareOriginalVMMaintenanceDraft(b, operation, action, cost, started)
	if err != nil {
		return fail()
	}
	until := started.Add(ttl)
	for _, bound := range []time.Time{draft.review.ValidUntil, b.recovery.validUntil, cost.cost.ValidUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !started.Before(until) {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	last := started
	current := func() bool {
		now := clock().UTC()
		ok := ctx.Err() == nil && !now.Before(last) && now.Before(until) && draft.current(now) && cost.current(b, now)
		last = now
		return ok
	}
	recovery, err := reads.recovery(ctx, draft)
	if err != nil || !current() || !recovery.current(draft, last) {
		return fail()
	}
	if err := reads.host(ctx); err != nil || !current() || !recovery.current(draft, last) {
		return fail()
	}
	compute, err := reads.compute(ctx, draft)
	if err != nil || !current() || !recovery.current(draft, last) || !compute.current(draft, last) {
		return fail()
	}
	host, err := reads.quiescence(ctx, b)
	if err != nil || !current() || !recovery.current(draft, last) || !compute.current(draft, last) || !host.current(b, last) {
		return fail()
	}
	snapshot, snapshotSHA, err := originalMaintenanceResourceSnapshot(b, recovery, compute, host)
	if err != nil || !current() {
		return fail()
	}
	final := draft.review
	final.ServiceEvidenceSHA256 = host.RecordsSHA256()
	final.ResourceObservationSHA256 = snapshotSHA
	document, err := json.Marshal(final)
	if err != nil || !current() {
		return fail()
	}
	history, err := readOriginalVMMaintenanceHistory(b.source.directory, document, last)
	if err != nil || !history.current(last) {
		return fail()
	}
	bound, err := bindOriginalVMMaintenanceObservations(history, recovery, compute, host, last)
	if err != nil || !bound.current(history, last) || !bytes.Equal(bound.JSON(), snapshot) {
		return fail()
	}
	if bound.validUntil.Before(until) {
		until = bound.validUntil
	}
	evidence, err := json.Marshal(vmMaintenancePreviewEvidence{"OriginalVMMaintenancePreviewEvidenceV1", history.digest, draft.digest, b.sourceSHA, b.recoveryRecordsSHA,
		snapshotSHA, host.RecordsSHA256(), cost.cost.RunningForecastSHA256, cost.cost.RetainedForecastSHA256,
		snapshot, started, until})
	if err != nil || !current() || !last.Before(until) || !history.review.ValidAt(last) || !bound.current(history, last) {
		return fail()
	}
	return OriginalVMMaintenancePreview{history.review, document, evidence, cost, until}, nil
}

type vmMaintenanceWorkloadInput struct {
	Schema           string                `json:"schema"`
	Account          string                `json:"account"`
	Project          string                `json:"project"`
	ApplyOperationID string                `json:"applyOperationId"`
	Month            time.Time             `json:"month"`
	Workload         growthMonthlyWorkload `json:"workload"`
}

func parseVMMaintenanceWorkloadInput(raw []byte) (vmMaintenanceWorkloadInput, error) {
	fail := func() (vmMaintenanceWorkloadInput, error) {
		return vmMaintenanceWorkloadInput{}, errVMMaintenancePreview
	}
	var input vmMaintenanceWorkloadInput
	if len(raw) == 0 || len(raw) > 128<<10 || decodeVersionJSON(raw, &input) != nil ||
		input.Schema != "OriginalVMMaintenanceWorkloadInputV1" || !accountPattern.MatchString(input.Account) ||
		!runProjectPattern.MatchString(input.Project) || !growthOperationPattern.MatchString(input.ApplyOperationID) || !iamValidUTC(input.Month) {
		return fail()
	}
	canonical, err := json.Marshal(input)
	var supplied, normalized any
	if err != nil || decodeVersionJSON(raw, &supplied) != nil || decodeVersionJSON(canonical, &normalized) != nil {
		return fail()
	}
	left, err := json.Marshal(supplied)
	if err != nil {
		return fail()
	}
	right, err := json.Marshal(normalized)
	if err != nil || !bytes.Equal(left, right) {
		return fail()
	}
	return input, nil
}

// ReviewOriginalVMMaintenance is bounded read-only discovery. A caller must
// supply an already issued original-host SSH credential. No approval, cloud
// lock or maintenance fence is created by this API.
func (c *ReadClient) ReviewOriginalVMMaintenance(ctx context.Context, o OriginalVMMaintenancePreviewOptions) (OriginalVMMaintenancePreview, error) {
	fail := func() (OriginalVMMaintenancePreview, error) {
		return OriginalVMMaintenancePreview{}, errVMMaintenancePreview
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil ||
		!accountPattern.MatchString(o.Account) || !runProjectPattern.MatchString(o.Project) ||
		!growthOperationPattern.MatchString(o.ApplyOperationID) || !growthOperationPattern.MatchString(o.RecoveryOperationID) ||
		!growthOperationPattern.MatchString(o.OperationID) || (o.Action != "stop" && o.Action != "restart") {
		return fail()
	}
	input, err := parseVMMaintenanceWorkloadInput(o.WorkloadJSON)
	if err != nil || input.Account != o.Account || input.Project != o.Project || input.ApplyOperationID != o.ApplyOperationID {
		return fail()
	}
	started := c.clock().UTC()
	b, err := readDiskGrowthBasis(o.Directory, o.ApplyOperationID, o.RecoveryOperationID, started)
	if err != nil || b.source.inputs.Account != o.Account || b.source.inputs.Project != o.Project ||
		!b.current(started) || o.OperationID == o.ApplyOperationID || o.OperationID == o.RecoveryOperationID {
		return fail()
	}
	if o.HostAccess == nil {
		return fail()
	}
	if _, err := checkGrowthMonthlyWorkload(b.source, input.Workload, input.Month, started); err != nil {
		return fail()
	}
	cost, err := c.readOriginalVMMaintenanceCost(ctx, b, input.Workload, input.Month)
	if err != nil || ctx.Err() != nil || !cost.current(b, c.clock().UTC()) {
		return fail()
	}
	var access hosttransport.Request
	issued := false
	result, err := observeOriginalVMMaintenancePreview(ctx, b, o.OperationID, o.Action, cost, c.clock, c.evidenceTTL, vmMaintenancePreviewReads{
		recovery: c.readOriginalVMMaintenanceRecovery,
		host: func(ctx context.Context) error {
			got, err := o.HostAccess(ctx)
			if err != nil || issued || !originalMaintenanceHostAccessMatches(b, got, c.clock().UTC()) {
				return errVMMaintenancePreview
			}
			access, issued = got, true
			return nil
		},
		compute: c.readOriginalVMMaintenanceCompute,
		quiescence: func(ctx context.Context, b *diskGrowthBasis) (originalVMMaintenanceQuiescence, error) {
			if !issued {
				return originalVMMaintenanceQuiescence{}, errVMMaintenancePreview
			}
			return c.readOriginalVMMaintenanceQuiescence(ctx, b, access)
		},
	})
	finished := c.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(started) || !result.review.ValidAt(finished) ||
		!finished.Before(result.evidenceUntil) || !cost.current(b, finished) {
		return fail()
	}
	return result, nil
}

func originalMaintenanceHostAccessMatches(b *diskGrowthBasis, access hosttransport.Request, now time.Time) bool {
	return originalMaintenanceAccessMatches(b, access, now, 5*time.Minute)
}

func originalMaintenanceAccessMatches(b *diskGrowthBasis, access hosttransport.Request, now time.Time, maximum time.Duration) bool {
	if b == nil || !b.current(now) || access.ControlRead == nil || access.HostKey == nil || access.Signer == nil {
		return false
	}
	grant := b.boot.grant.Configuration()
	target := hosttransport.ControlReadTarget{Control: grant.Control, InstanceID: b.source.host.Instance.ID,
		Instance: b.source.host.Instance.Name, Zone: b.source.host.Zone, ServiceAccount: grant.Resources.ServiceAccount}
	signerKey := access.Signer.PublicKey()
	return *access.ControlRead == target && signerKey != nil &&
		access.SessionKeySHA256 == b.boot.grant.SessionKeySHA256() &&
		access.Stack == b.source.inputs.StackDirectory && access.ReleaseSHA256 == b.source.inputs.Executor.BundleSHA256 &&
		iamValidUTC(access.ExpiresAt) && access.ExpiresAt.Nanosecond() == 0 &&
		now.Before(access.ExpiresAt) && access.ExpiresAt.Sub(now) <= maximum
}
