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
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func backupConfigurationRequestBinding(r BackupConfigurationRequest) (string, error) {
	if validateBackupConfiguration(r) != nil {
		return "", errBackupDeny
	}
	home, err := RenderBackupDenyPolicy(r.Home)
	if err != nil {
		return "", err
	}
	dr, err := RenderBackupDenyPolicy(r.DR)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(struct {
		Manifest, HomeBinding, DRBinding, HomeUID, DRUID string
		HomeBucket, DRBucket                             control.BucketDescriptor
	}{r.Home.Configuration.Revision(), home.bindingSHA, dr.bindingSHA, r.HomePolicyUID, r.DRPolicyUID, r.HomeBucket, r.DRBucket})
	if err != nil {
		return "", errBackupDeny
	}
	return backupHash(data), nil
}

func (o BackupAccessObservation) ObservedAt() time.Time { return o.observedAt }
func (o BackupAccessObservation) ValidUntil() time.Time { return o.validUntil }
func (o BackupAccessObservation) MatchesConfiguration(r BackupConfigurationRequest, account string, now time.Time) bool {
	binding, err := backupConfigurationRequestBinding(r)
	return err == nil && binding == o.requestSHA256 && o.account == account && len(o.data) > 0 && backupHash(o.data) == o.hash && !o.observedAt.IsZero() && !now.Before(o.observedAt) && now.Before(o.validUntil)
}

// PBMProtectionObservation combines opaque provider observations without granting
// mutation authority. The controller must still verify approval and continuous
// environment ownership before signing a host permit. Token issuance, actual
// storage probes, backup continuity and successful restore are not certified.
type PBMProtectionObservation struct {
	data                   []byte
	hash                   string
	observedAt, validUntil time.Time
	account, requestSHA256 string
	configurationSHA256    string
}

func (o PBMProtectionObservation) JSON() []byte          { return bytes.Clone(o.data) }
func (o PBMProtectionObservation) SHA256() string        { return o.hash }
func (o PBMProtectionObservation) ObservedAt() time.Time { return o.observedAt }
func (o PBMProtectionObservation) ValidUntil() time.Time { return o.validUntil }

// MatchesHostRequest binds consumption to the complete original host request,
// including the controller key, plan, scripts and authorization expiry. It does
// not approve that request or certify a host claim/container. Those gates belong
// to the controller issuer. A source observation's lifetime is never refreshed.
func (o PBMProtectionObservation) MatchesHostRequest(account string, request hostoperation.Request, desired host.PBMStorageConfiguration, now time.Time) bool {
	data, err := json.Marshal(request)
	return err == nil && account != "" && account == o.account && len(o.data) > 0 && backupHash(o.data) == o.hash && backupHash(data) == o.requestSHA256 && desired.ManifestRevision() == request.ManifestSHA256 && desired.SHA256() != "" && desired.SHA256() == o.configurationSHA256 && !now.IsZero() && !o.observedAt.IsZero() && !now.Before(o.observedAt) && now.Before(o.validUntil)
}

// BindPBMProtection rejects mixed-account, mixed-manifest, replaced-identity and
// expired observations. Binding never refreshes observation time or extends a
// source's lifetime. Callers cannot construct the nonzero opaque inputs.
func BindPBMProtection(r BackupConfigurationRequest, access BackupAccessObservation, disks HostDiskBinding, identity HostBackupIdentity, request hostoperation.Request, now time.Time) (PBMProtectionObservation, error) {
	return bindPBMProtectionUntil(r, access, disks, identity, request, now, time.Time{})
}

func bindPBMProtectionUntil(r BackupConfigurationRequest, access BackupAccessObservation, disks HostDiskBinding, identity HostBackupIdentity, request hostoperation.Request, now, deadline time.Time) (PBMProtectionObservation, error) {
	c := r.Home.Configuration
	target := disks.Target()
	desired, err := host.RenderProvisionedPBMStorage(c)
	if err != nil || !access.MatchesConfiguration(r, target.Account, now) || target != identity.target || target.Project != c.Project() || target.Zone != c.Zone() || target.Instance.Name != c.Instance() || target.Data.Name != c.DataDisk() || r.Home.Writer.Email != c.HostServiceAccount() || request.ManifestSHA256 != c.Revision() || !disks.MatchesHost(request, now) || !identity.MatchesHost(request, r.Home.Writer, now) {
		return PBMProtectionObservation{}, errBackupDeny
	}
	observed := access.ObservedAt()
	until := access.ValidUntil()
	if !deadline.IsZero() && deadline.Before(until) {
		until = deadline
	}
	for _, at := range []time.Time{disks.ObservedAt(), identity.ObservedAt()} {
		if at.Before(observed) {
			observed = at
		}
	}
	for _, limit := range []time.Time{disks.ValidUntil(), identity.ValidUntil(), request.ExpiresAt, observed.Add(5 * time.Minute)} {
		if limit.Before(until) {
			until = limit
		}
	}
	if now.IsZero() || now.Before(observed) || !now.Before(until) {
		return PBMProtectionObservation{}, errBackupDeny
	}
	requestData, err := json.Marshal(request)
	if err != nil {
		return PBMProtectionObservation{}, errBackupDeny
	}
	requestSHA := backupHash(requestData)
	data, err := json.Marshal(struct {
		Schema                              string
		Access                              json.RawMessage
		Host                                HostDiskTarget
		Writer                              IAMServiceAccountObservation
		HostIdentitySHA256                  string
		HostRequestSHA256                   string
		ManifestSHA256, ConfigurationSHA256 string
		ObservedAt, ValidUntil              time.Time
	}{"PBMProtectionObservationV1", access.JSON(), target, r.Home.Writer, identity.SHA256(), requestSHA, c.Revision(), desired.SHA256(), observed, until})
	if err != nil {
		return PBMProtectionObservation{}, errBackupDeny
	}
	return PBMProtectionObservation{data: data, hash: backupHash(data), observedAt: observed, validUntil: until, account: target.Account, requestSHA256: requestSHA, configurationSHA256: desired.SHA256()}, nil
}

// ObservePBMProtection gathers the provider prerequisites for the exact host
// request. The short-lived VM observations run last, after the permission
// matrix. All stages share the original request deadline; none renews approval.
// This read-only observation grants no host permit or mutation authority.
func (c *ReadClient) ObservePBMProtection(ctx context.Context, account string, r BackupConfigurationRequest, target HostDiskTarget, request hostoperation.Request) (PBMProtectionObservation, error) {
	if c == nil || c.boundary == nil {
		return PBMProtectionObservation{}, errBackupDeny
	}
	return observePBMProtection(ctx, c, c.clock, c.evidenceTTL, account, r, target, request)
}

// Only locally selected stage names may reach session diagnostics.
type pbmObservationFailure struct{ stage string }

func (e pbmObservationFailure) Error() string { return errBackupDeny.Error() }
func (e pbmObservationFailure) Unwrap() error { return errBackupDeny }
func pbmObservationFailureStage(err error) string {
	var failure pbmObservationFailure
	if errors.As(err, &failure) {
		return failure.stage
	}
	return "observation"
}

type pbmProtectionReader interface {
	ObserveBackupAccess(context.Context, string, BackupConfigurationRequest) (BackupAccessObservation, error)
	ObserveHostBackupIdentity(context.Context, HostDiskTarget, IAMServiceAccountObservation) (HostBackupIdentity, error)
	ObserveHostDisks(context.Context, HostDiskTarget) (HostDiskBinding, error)
}

func observePBMProtection(ctx context.Context, reader pbmProtectionReader, clock func() time.Time, ttl time.Duration, account string, r BackupConfigurationRequest, target HostDiskTarget, request hostoperation.Request) (PBMProtectionObservation, error) {
	stage := "request"
	fail := func() (PBMProtectionObservation, error) {
		return PBMProtectionObservation{}, pbmObservationFailure{stage}
	}
	if ctx == nil || ctx.Err() != nil || reader == nil || clock == nil || ttl <= 0 {
		return fail()
	}
	started := clock().UTC()
	c := r.Home.Configuration
	if !validHostDiskTarget(target, started) || account != target.Account || validateBackupConfiguration(r) != nil || target.Project != c.Project() || target.Zone != c.Zone() || target.Instance.Name != c.Instance() || target.Data.Name != c.DataDisk() || r.Home.Writer.Email != c.HostServiceAccount() || request.ManifestSHA256 != c.Revision() || request.Project != target.Project || request.Zone != target.Zone || request.InstanceID != target.Instance.ID || request.BootDevice != target.Boot.Device || request.DataDevice != target.Data.Device || !started.Before(request.ExpiresAt) {
		return fail()
	}
	if _, err := host.RenderProvisionedPBMStorage(c); err != nil {
		return fail()
	}
	request.Scripts = append([]string(nil), request.Scripts...)
	until := started.Add(ttl)
	for _, deadline := range []time.Time{request.ExpiresAt, started.Add(5 * time.Minute)} {
		if deadline.Before(until) {
			until = deadline
		}
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	previous := started
	fresh := func() bool {
		now := clock().UTC()
		valid := ctx.Err() == nil && !now.Before(previous) && now.Before(until)
		previous = now
		return valid
	}
	stage = "access"
	access, err := reader.ObserveBackupAccess(ctx, account, r)
	if err != nil || !fresh() || !access.MatchesConfiguration(r, account, previous) {
		return fail()
	}
	stage = "identity"
	identity, err := reader.ObserveHostBackupIdentity(ctx, target, r.Home.Writer)
	if err != nil || !fresh() || !identity.MatchesHost(request, r.Home.Writer, previous) {
		return fail()
	}
	stage = "disks"
	disks, err := reader.ObserveHostDisks(ctx, target)
	if err != nil || !fresh() {
		return fail()
	}
	observation, err := bindPBMProtectionUntil(r, access, disks, identity, request, previous, until)
	if err != nil {
		stage = "binding"
		return fail()
	}
	return observation, nil
}
