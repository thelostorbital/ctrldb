// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

var errApplicationHistory = errors.New("original application access history unavailable, changed or mismatched")

// ApplicationHistory is a checked snapshot of local provisioning custody. It
// establishes original identities, never current host state or mutation rights.
// Preserve the trusted state directory: the signed permit authenticates its
// authorization, not each returned UUID or provider acknowledgement. The
// completed journal and its digests rely on local custody.
type ApplicationHistory struct {
	source        *diskGrowthSource
	grant         *hostoperation.SignedBootAuthorization
	configuration config.ProvisioningConfiguration
	receipt       hostoperation.AccessReceipt
	secrets       map[string]EscrowSinkIdentity
	data          []byte
	digest        string
}

func (h *ApplicationHistory) JSON() []byte {
	if h == nil {
		return nil
	}
	return bytes.Clone(h.data)
}
func (h *ApplicationHistory) SHA256() string {
	if h == nil {
		return ""
	}
	return h.digest
}

// ReadApplicationHistory verifies completed apply, original VM/disks/enrollment,
// activation, signed access permit, successful receipt and creation journals.
// All evidence is historical; expired provisioning authority stays expired.
func ReadApplicationHistory(directory control.StateDirectory, operation string, now time.Time) (*ApplicationHistory, error) {
	stage := "completed apply"
	fail := func() (*ApplicationHistory, error) { return nil, fmt.Errorf("%w: %s", errApplicationHistory, stage) }
	s, err := readDiskGrowthSource(directory, operation, now)
	if err != nil {
		return fail()
	}
	stage = "original activation"
	boot, err := s.originalBootEvidence()
	if err != nil {
		return fail()
	}
	stage = "original enrollment"
	var enrollment hostoperation.SessionEnrollmentInput
	var enrolled hostoperation.SessionEnrollmentReceipt
	prefix := "deployment-host-enrollment-" + operation
	if !s.read(prefix+".inputs.json", &enrollment) || !s.read(prefix+".receipt.json", &enrolled) {
		return fail()
	}
	runner, err := hostoperation.ParseRunnerInput(enrollment.RunnerInput, enrolled.RecordedAt)
	if err != nil {
		return fail()
	}
	var input hostoperation.RunnerInput
	if !canonicalGrowthRecord(enrollment.RunnerInput, &input) {
		return fail()
	}
	cfg := runner.Configuration()
	desired, err := host.RenderProvisionedAccess(cfg)
	if err != nil {
		return fail()
	}
	var activation struct {
		Schema              string
		Ownership           json.RawMessage
		Document, Signature []byte
	}
	var grant hostoperation.BootAuthorization
	if !s.read("host-admission-"+operation+".activation.intent.json", &activation) || !canonicalGrowthRecord(activation.Document, &grant) {
		return fail()
	}
	stage = "original access receipt"
	receipt, err := readOriginalAccessReceipt(s, enrollment.PublicKey, desired, enrolled.RecordedAt, input.Request.ExpiresAt, grant)
	if err != nil {
		return nil, err
	}
	stage = "original secret creation"
	targets, err := s.originalSecrets()
	if err != nil {
		return fail()
	}
	secrets := map[string]EscrowSinkIdentity{}
	for _, target := range targets {
		secrets[target.Identity.Name] = target.Identity
	}
	stage = "original secret/version binding"
	ca, ok := secrets[desired.CASecret()]
	if !ok || receipt.CA.AddedAt.Before(ca.CreatedAt) {
		return fail()
	}
	for _, profile := range receipt.Profiles {
		var parent string
		for _, p := range desired.Profiles() {
			if p.Name == profile.Profile {
				parent = p.Secret
			}
		}
		identity, ok := secrets[parent]
		if !ok || identity.Key != "access-"+profile.Profile || profile.Secret.AddedAt.Before(identity.CreatedAt) || profile.Proof.Address != boot.grant.Configuration().PrivateAddress {
			return fail()
		}
	}
	stage = "unchanged custody"
	records, err := json.Marshal(s.files)
	if err != nil || !s.unchanged() {
		return fail()
	}
	data, err := json.Marshal(struct {
		Schema, OperationID, Account, RecordsSHA256, CompletionSHA256, EnrollmentSHA256, BootSHA256 string
		Receipt                                                                                     hostoperation.AccessReceipt
		Secrets                                                                                     map[string]EscrowSinkIdentity
	}{"ApplicationHistoryV1", operation, s.inputs.Account, backupHash(records), backupHash(s.file("deployment-storage-admission-" + operation + ".deployment-terminal-result.json")), backupHash(s.file(prefix + ".receipt.json")), boot.grant.SHA256(), receipt, secrets})
	if err != nil {
		return fail()
	}
	return &ApplicationHistory{s, boot.grant, cfg, receipt, secrets, data, backupHash(data)}, nil
}

func readOriginalAccessReceipt(s *diskGrowthSource, public []byte, desired host.AccessConfiguration, enrolled, expires time.Time, boot hostoperation.BootAuthorization) (hostoperation.AccessReceipt, error) {
	stage := "access journals"
	fail := func() (hostoperation.AccessReceipt, error) {
		return hostoperation.AccessReceipt{}, fmt.Errorf("%w: %s", errApplicationHistory, stage)
	}
	op := s.approval.Scope().OperationID
	prefix := "host-admission-" + op + ".protection.access"
	var intent growthRestoreIntent
	var result struct {
		Schema string
		Frame  hostoperation.ControllerFrame
	}
	var verified struct {
		Schema    string
		Ownership json.RawMessage
	}
	var frame struct {
		Schema    string          `json:"schema"`
		Kind      string          `json:"kind"`
		Receipt   json.RawMessage `json:"receipt"`
		Succeeded bool            `json:"succeeded"`
		Terminal  bool            `json:"terminal"`
	}
	var session struct {
		Schema   string
		Progress control.DeploymentHostSessionProgress
		Verified map[string][]byte
	}
	var p hostoperation.AccessProtectionPermit
	var receipt hostoperation.AccessReceipt
	if !s.read(prefix+".intent.json", &intent) || !s.read(prefix+".result.json", &result) || !s.read(prefix+".verified.json", &verified) || intent.Schema != "DeploymentHostProtectionIntentV1" || intent.Kind != "access" || result.Schema != "DeploymentHostProtectionResultV1" || result.Frame.Kind != "protection-result" || len(result.Frame.Signature) != 0 || !canonicalGrowthRecord(result.Frame.Document, &frame) || frame.Schema != "HostControllerProtectionResultV1" || frame.Kind != "access" || !frame.Succeeded || frame.Terminal || verified.Schema != "DeploymentHostProtectionVerifiedV1" || !canonicalGrowthRecord(intent.Document, &p) || !canonicalGrowthRecord(frame.Receipt, &receipt) || !s.read("deployment-host-session-"+op+".outcome.json", &session) || session.Progress.HasFailureDiagnostic() || !bytes.Equal(session.Verified["access"], frame.Receipt) {
		return fail()
	}
	stage = "access permit and ownership"
	signed, err := hostoperation.VerifyAccessPermit(public, intent.Document, intent.Signature, p.ObservedAt)
	if err != nil || p.ProjectNumber != s.number || p.ClaimSHA256 != boot.ClaimSHA256 || p.ObservedAt.Before(enrolled) || p.ValidUntil.After(expires) || p.ObservedAt.After(boot.IssuedAt) || signed.ValidateAccessReceipt(frame.Receipt, desired, op, true, boot.IssuedAt) != nil || !s.historicalOwner(intent.IssuedOwnership, p.ObservedAt) || !s.historicalOwner(intent.DispatchOwnership, receipt.StartedAt) {
		return fail()
	}
	stage = "access CA binding"
	for _, f := range boot.Configuration.Files {
		if f.Path == "tls/mongod/ca.pem" && receipt.CA.SHA256 != f.SHA256 {
			return fail()
		}
	}
	if len(receipt.Profiles) == 0 {
		return fail()
	}
	stage = "access verification ownership"
	completed := receipt.Profiles[len(receipt.Profiles)-1].Standby.ObservedAt
	var owner struct {
		ObservedAt time.Time
		Descriptor control.ProviderObjectDescriptorV1
	}
	if json.Unmarshal(verified.Ownership, &owner) != nil || owner.ObservedAt.After(boot.IssuedAt) || owner.Descriptor.TimeCreated.After(boot.IssuedAt) || !s.historicalVerificationOwner(verified.Ownership, completed) {
		return fail()
	}
	return receipt, nil
}

// ObserveOriginalApplicationSecretState uses only the original receipt's version
// claim. After a rotation it deliberately fails: later versions require their
// own authenticated rotation history. It never infers custody from live data.
func (c *ReadClient) ObserveOriginalApplicationSecretState(ctx context.Context, h *ApplicationHistory, profile string) (ApplicationSecretStateObservation, error) {
	request, err := h.originalApplicationSecretRequest(profile)
	if err != nil {
		return ApplicationSecretStateObservation{}, errApplicationHistory
	}
	observed, err := c.ObserveApplicationSecretState(ctx, h.source.inputs.Account, request)
	if err != nil || !h.source.unchanged() {
		return ApplicationSecretStateObservation{}, errApplicationHistory
	}
	return observed, nil
}

// ObserveOriginalApplicationSecretAccess derives enabled-version pins from the
// checked apply receipt and rechecks local custody after all provider reads.
// Later rotations need their own authenticated history, never live inference.
func (c *ReadClient) ObserveOriginalApplicationSecretAccess(ctx context.Context, h *ApplicationHistory, profile string) (ApplicationSecretAccessObservation, error) {
	request, err := h.originalApplicationSecretRequest(profile)
	if err != nil {
		return ApplicationSecretAccessObservation{}, errApplicationHistory
	}
	observed, err := c.observeApplicationSecretAccess(ctx, h.source.inputs.Account, request, applicationRotationReviewWindow)
	if err != nil || !h.source.unchanged() {
		return ApplicationSecretAccessObservation{}, errApplicationHistory
	}
	return observed, nil
}

func (h *ApplicationHistory) originalApplicationSecretRequest(profile string) (ApplicationSecretStateRequest, error) {
	fail := func() (ApplicationSecretStateRequest, error) {
		return ApplicationSecretStateRequest{}, errApplicationHistory
	}
	if h == nil || h.source == nil || !h.source.unchanged() || backupHash(h.data) != h.digest {
		return fail()
	}
	desired, err := host.RenderProvisionedAccess(h.configuration)
	if err != nil {
		return fail()
	}
	for i, p := range desired.Profiles() {
		if p.Name != profile {
			continue
		}
		v := h.receipt.Profiles[i].Secret
		return ApplicationSecretStateRequest{Configuration: h.configuration, Profile: profile, Original: h.secrets[p.Secret], EnabledVersions: []EscrowVersionClaim{{Key: "access-" + profile, Version: v.Version, HostReportedSHA256: v.SHA256}}, LatestVersion: v.Version}, nil
	}
	return fail()
}
