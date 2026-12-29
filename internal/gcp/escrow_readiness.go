// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// EscrowReadinessRequest supplies original identities from separate creation or
// adoption evidence. Reading matching metadata does not establish ownership.
type EscrowReadinessRequest struct {
	Configuration config.ProvisioningConfiguration
	Sinks         []EscrowSinkIdentity
	Writer        IAMServiceAccountObservation
	Host          HostDiskTarget
	Request       hostoperation.Request
}

// EscrowReadinessObservation binds configuration checks to the original host
// request. It is not an escrow permit, effective permission proof, exposure
// approval, secret recovery proof, or proof of audit delivery.
type EscrowReadinessObservation struct {
	data                                                []byte
	digest, account, requestSHA256, configurationSHA256 string
	observedAt, validUntil                              time.Time
}

func (o EscrowReadinessObservation) JSON() []byte          { return bytes.Clone(o.data) }
func (o EscrowReadinessObservation) SHA256() string        { return o.digest }
func (o EscrowReadinessObservation) ObservedAt() time.Time { return o.observedAt }
func (o EscrowReadinessObservation) ValidUntil() time.Time { return o.validUntil }
func (o EscrowReadinessObservation) MatchesHostRequest(account string, request hostoperation.Request, desired host.EscrowConfiguration, now time.Time) bool {
	raw, err := json.Marshal(request)
	return err == nil && account != "" && account == o.account && len(o.data) > 0 && backupHash(o.data) == o.digest && backupHash(raw) == o.requestSHA256 && desired.ManifestRevision() == request.ManifestSHA256 && desired.SHA256() != "" && desired.SHA256() == o.configurationSHA256 && !o.observedAt.IsZero() && !now.Before(o.observedAt) && now.Before(o.validUntil)
}

type escrowReadinessReader interface {
	ObserveEscrowInheritance(context.Context, string, config.ProvisioningConfiguration) (EscrowInheritanceObservation, error)
	ObserveEscrowAudit(context.Context, string, config.ProvisioningConfiguration) (EscrowAuditObservation, error)
	ObserveEscrowSinks(context.Context, string, config.ProvisioningConfiguration, []EscrowSinkIdentity) (EscrowSinkObservation, error)
	ObserveEscrowResourceIAM(context.Context, string, config.ProvisioningConfiguration, EscrowSinkObservation) (EscrowResourceIAMObservation, error)
	observeEscrowWriteAccess(context.Context, string, config.ProvisioningConfiguration, []EscrowSinkIdentity, EscrowSinkObservation, EscrowResourceIAMObservation) (escrowWriteAccessObservation, error)
	ObserveHostBackupIdentity(context.Context, HostDiskTarget, IAMServiceAccountObservation) (HostBackupIdentity, error)
	ObserveHostDisks(context.Context, HostDiskTarget) (HostDiskBinding, error)
}

// ObserveEscrowReadiness reads inherited grants, audit configuration, sinks and
// direct IAM before collecting short-lived original-host observations. It never
// reads or writes secret payloads and never renews the original request deadline.
func (c *ReadClient) ObserveEscrowReadiness(ctx context.Context, account string, r EscrowReadinessRequest) (EscrowReadinessObservation, error) {
	if c == nil || c.boundary == nil {
		return EscrowReadinessObservation{}, errEscrowIAM
	}
	return observeEscrowReadiness(ctx, c, c.clock, c.evidenceTTL, account, r)
}

func validEscrowReadiness(account string, r EscrowReadinessRequest, now time.Time) (host.EscrowConfiguration, error) {
	c, target, request := r.Configuration, r.Host, r.Request
	desired, err := host.RenderProvisionedEscrow(c)
	if err != nil || !validHostDiskTarget(target, now) || account != target.Account || target.Project != c.Project() || target.Zone != c.Zone() || target.Instance.Name != c.Instance() || target.Data.Name != c.DataDisk() || r.Writer.Email != desired.WriterServiceAccount() || r.Writer.Disabled || request.ManifestSHA256 != c.Revision() || request.Project != target.Project || request.Zone != target.Zone || request.InstanceID != target.Instance.ID || request.BootDevice != target.Boot.Device || request.DataDevice != target.Data.Device || !now.Before(request.ExpiresAt) || len(r.Sinks) != 4 {
		return host.EscrowConfiguration{}, errEscrowIAM
	}
	raw, err := json.Marshal(r.Writer)
	parsed, parseErr := iamParseServiceAccount(raw, c.Project(), desired.WriterServiceAccount())
	if err != nil || parseErr != nil || parsed != r.Writer {
		return host.EscrowConfiguration{}, errEscrowIAM
	}
	claims := map[string]EscrowSinkIdentity{}
	for _, claim := range r.Sinks {
		if _, exists := claims[claim.Key]; exists || claim.CreatedAt.IsZero() || claim.CreatedAt.Location() != time.UTC || claim.CreatedAt.After(now) {
			return host.EscrowConfiguration{}, errEscrowSinks
		}
		claims[claim.Key] = claim
	}
	for _, sink := range desired.Secrets() {
		if claims[sink.Key].Name != sink.Name {
			return host.EscrowConfiguration{}, errEscrowSinks
		}
	}
	return desired, nil
}

func observeEscrowReadiness(ctx context.Context, reader escrowReadinessReader, clock func() time.Time, ttl time.Duration, account string, r EscrowReadinessRequest) (EscrowReadinessObservation, error) {
	fail := func() (EscrowReadinessObservation, error) { return EscrowReadinessObservation{}, errEscrowIAM }
	if ctx == nil || ctx.Err() != nil || reader == nil || clock == nil || ttl <= 0 {
		return fail()
	}
	started := clock().UTC()
	desired, err := validEscrowReadiness(account, r, started)
	if err != nil {
		return fail()
	}
	r.Sinks = append([]EscrowSinkIdentity(nil), r.Sinks...)
	r.Request.Scripts = append([]string(nil), r.Request.Scripts...)
	until := started.Add(ttl)
	for _, at := range []time.Time{r.Request.ExpiresAt, started.Add(5 * time.Minute)} {
		if at.Before(until) {
			until = at
		}
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	previous := started
	fresh := func() bool {
		now := clock().UTC()
		ok := ctx.Err() == nil && !now.Before(previous) && now.Before(until)
		previous = now
		return ok
	}
	inherited, err := reader.ObserveEscrowInheritance(ctx, account, r.Configuration)
	if err != nil || !fresh() || !inherited.TrustedReadersCovered(account, desired, previous) {
		return fail()
	}
	audit, err := reader.ObserveEscrowAudit(ctx, account, r.Configuration)
	if err != nil || !fresh() || !audit.Matches(account, desired, previous) {
		return fail()
	}
	sinks, err := reader.ObserveEscrowSinks(ctx, account, r.Configuration, r.Sinks)
	if err != nil || !fresh() || !sinks.Matches(account, desired, previous) {
		return fail()
	}
	iam, err := reader.ObserveEscrowResourceIAM(ctx, account, r.Configuration, sinks)
	if err != nil || !fresh() || !iam.Matches(account, desired, previous) {
		return fail()
	}
	access, err := reader.observeEscrowWriteAccess(ctx, account, r.Configuration, r.Sinks, sinks, iam)
	if err != nil || !fresh() || !access.matches(account, desired, previous) {
		return fail()
	}
	identity, err := reader.ObserveHostBackupIdentity(ctx, r.Host, r.Writer)
	if err != nil || !fresh() || identity.target != r.Host || !identity.MatchesHost(r.Request, r.Writer, previous) {
		return fail()
	}
	disks, err := reader.ObserveHostDisks(ctx, r.Host)
	if err != nil || !fresh() || disks.Target() != r.Host || !disks.MatchesHost(r.Request, previous) {
		return fail()
	}
	// Recheck every source at consumption: later reads cannot refresh earlier
	// observations or turn stale inherited policy evidence into write clearance.
	if !inherited.TrustedReadersCovered(account, desired, previous) || !audit.Matches(account, desired, previous) || !sinks.Matches(account, desired, previous) || !iam.Matches(account, desired, previous) || !identity.MatchesHost(r.Request, r.Writer, previous) || !access.matches(account, desired, previous) {
		return fail()
	}
	observed := started
	for _, at := range []time.Time{inherited.observedAt, audit.observedAt, sinks.observedAt, iam.observedAt, access.observedAt, identity.ObservedAt(), disks.ObservedAt()} {
		if at.Before(observed) {
			observed = at
		}
	}
	for _, at := range []time.Time{inherited.validUntil, audit.validUntil, sinks.validUntil, iam.validUntil, access.validUntil, identity.ValidUntil(), disks.ValidUntil(), observed.Add(5 * time.Minute)} {
		if at.Before(until) {
			until = at
		}
	}
	if !previous.Before(until) {
		return fail()
	}
	request, err := json.Marshal(r.Request)
	if err != nil {
		return fail()
	}
	requestHash := backupHash(request)
	data, err := json.Marshal(struct {
		Schema, Account, ManifestSHA256, ConfigurationSHA256, RequestSHA256 string
		Inheritance, Audit, Sinks, IAM, WriteAccess                         json.RawMessage
		Host                                                                HostDiskTarget
		Writer                                                              IAMServiceAccountObservation
		HostIdentitySHA256                                                  string
		ObservedAt, ValidUntil                                              time.Time
		MutationAuthorized, EffectivePermissionsVerified                    bool
	}{"EscrowReadinessV1", account, r.Configuration.Revision(), desired.SHA256(), requestHash, inherited.JSON(), audit.JSON(), sinks.JSON(), iam.JSON(), bytes.Clone(access.data), r.Host, r.Writer, identity.SHA256(), observed, until, false, false})
	if err != nil {
		return fail()
	}
	return EscrowReadinessObservation{data, backupHash(data), account, requestHash, desired.SHA256(), observed, until}, nil
}
