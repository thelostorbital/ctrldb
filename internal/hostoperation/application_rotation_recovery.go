// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/base64"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// PITRWindowEndByteVerification uses the same bounded object-read fields as a
// bridge receipt, but a distinct schema and binding to the full window/end
// observation. It verifies one object's bytes, not PBM semantics or a restore.
type PITRWindowEndByteVerification PITRByteVerification

func (r PITRWindowEndByteVerification) Matches(input hostmongo.PITRWindowEnd, original hostmongo.BackupSnapshot, now time.Time) bool {
	for _, value := range []string{r.Generation, r.Metageneration} {
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil || n <= 0 || strconv.FormatInt(n, 10) != value {
			return false
		}
	}
	crc, err := base64.StdEncoding.DecodeString(r.CRC32C)
	return r.Schema == "PITRWindowEndByteVerificationV1" && r.InputSHA256 == input.SHA256() &&
		input.MatchesBackup(original, input.Window.ReplicaSet, r.ObservedAt) && r.Size > 0 && r.DecodedSize == input.Chunk.Size &&
		r.Bucket != "" && strings.HasSuffix(r.Object, "/"+input.Chunk.File) && hashPattern.MatchString(r.BucketDescriptorSHA256) && hashPattern.MatchString(r.BucketSettingsSHA256) && hashPattern.MatchString(r.SHA256) &&
		err == nil && len(crc) == 4 && base64.StdEncoding.EncodeToString(crc) == r.CRC32C && !now.IsZero() && now.Location() == time.UTC &&
		r.ObservedAt.Location() == time.UTC && r.VerifiedAt.Location() == time.UTC && r.ValidUntil.Location() == time.UTC &&
		!r.VerifiedAt.Before(r.ObservedAt) && !r.VerifiedAt.After(now) && now.Before(r.ValidUntil) && !r.ValidUntil.After(r.ObservedAt.Add(2*time.Minute))
}

// ApplicationRotationRecoveryObservation binds live native metadata to this
// retained session. RecoveryInput identifies the exact bridge for independent
// provider byte verification; this report alone proves neither object bytes,
// effective IAM, a restore nor permission to change a password.
type ApplicationRotationRecoveryObservation struct {
	Schema              string                       `json:"schema"`
	OperationID         string                       `json:"operationId"`
	RequestSHA256       string                       `json:"requestSHA256"`
	AuthorizationSHA256 string                       `json:"authorizationSHA256"`
	AutomationSHA256    string                       `json:"automationSHA256"`
	Health              DatabaseHealthObservation    `json:"health"`
	Storage             hostmongo.PBMStorageSnapshot `json:"storage"`
	RecoveryInput       PITRVerificationInput        `json:"recoveryInput"`
	WindowEnd           hostmongo.PITRWindowEnd      `json:"windowEnd"`
	ObservedAt          time.Time                    `json:"observedAt"`
	ValidUntil          time.Time                    `json:"validUntil"`
}

type applicationRecoveryReader interface {
	ObservePBMStorage(context.Context) (hostmongo.PBMStorageSnapshot, error)
	Primary(context.Context) (hostmongo.PrimarySnapshot, error)
	Agent(context.Context) (hostmongo.Snapshot, error)
	WindowEnd(context.Context, hostmongo.BackupIdentity) (hostmongo.PITRWindowEnd, error)
	Bridge(context.Context, hostmongo.BackupIdentity) (hostmongo.PITRBridge, error)
	Recheck(context.Context) error
}

type enrolledApplicationRecoveryReader struct{ enrolledBackupReader }

func (r enrolledApplicationRecoveryReader) Primary(ctx context.Context) (hostmongo.PrimarySnapshot, error) {
	return hostmongo.ObservePrimary(ctx, r.d.id, r.d.ca, r.d.password)
}
func (r enrolledApplicationRecoveryReader) Agent(ctx context.Context) (hostmongo.Snapshot, error) {
	return hostmongo.ObservePBM(ctx, r.d.id, r.d.ca, r.d.password)
}
func (r enrolledApplicationRecoveryReader) WindowEnd(ctx context.Context, b hostmongo.BackupIdentity) (hostmongo.PITRWindowEnd, error) {
	return hostmongo.ObservePBMPITRWindowEnd(ctx, r.d.id, r.d.ca, r.d.password, r.d.desired, b)
}
func (r enrolledApplicationRecoveryReader) Bridge(ctx context.Context, b hostmongo.BackupIdentity) (hostmongo.PITRBridge, error) {
	return hostmongo.ObservePBMPITRBridge(ctx, r.d.id, r.d.ca, r.d.password, r.d.desired, b)
}

// ObserveRecovery requires a completed scheduled backup and no unresolved
// automation attempt. It never substitutes an arbitrary live backup for the
// locally owned original. The running PITR worker remains enabled throughout.
func (s *ApplicationRotationCustody) ObserveRecovery(ctx context.Context) (ApplicationRotationRecoveryObservation, error) {
	if s == nil {
		return ApplicationRotationRecoveryObservation{}, ErrApplicationRotationRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() (ApplicationRotationRecoveryObservation, error) {
		s.failed = true
		s.clearRecoveryEvidence()
		return ApplicationRotationRecoveryObservation{}, ErrApplicationRotationRequest
	}
	if s.revalidate(ctx, s.request) != nil {
		return fail()
	}
	bounded, cancel := context.WithDeadline(ctx, s.request.request.ValidUntil)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	d, err := openEnrolledDatabase(bounded, s.root, s.native.releaseKey, s.native.version, s.pin)
	if err != nil {
		return fail()
	}
	defer d.close()
	if d.proof.SHA256() != s.native.proof.SHA256() || !d.pitrEnabled || d.pitrSpan < time.Minute || d.pitrSpan > 24*time.Hour {
		return fail()
	}
	reader := enrolledApplicationRecoveryReader{enrolledBackupReader{d}}
	records, err := observeQuiescentAutomation(bounded, s.gate, s.root, d.desired, reader.enrolledBackupReader)
	if err != nil || records.CompletedRuns < 1 || records.LatestBackup.Name == "" || s.revalidate(bounded, s.request) != nil {
		return fail()
	}
	s.native.mu.Lock()
	before := s.native.observation
	s.native.mu.Unlock()
	result, err := readApplicationRotationRecovery(bounded, d.desired, d.id, records.LatestBackup, d.pitrSpan, reader, walltime.Now)
	if err != nil {
		return fail()
	}
	afterRecords, err := observeQuiescentAutomation(bounded, s.gate, s.root, d.desired, reader.enrolledBackupReader)
	if err != nil || afterRecords != records || s.revalidate(bounded, s.request) != nil || d.recheck(bounded) != nil {
		return fail()
	}
	s.native.mu.Lock()
	after := s.native.observation
	s.native.mu.Unlock()
	now := walltime.Now()
	result.Health, err = bindDatabaseHealth(before, after, result.Health, now)
	if err != nil || !now.Before(result.ValidUntil) || bounded.Err() != nil {
		return fail()
	}
	for _, limit := range []time.Time{s.request.request.ValidUntil, s.owner.validUntil, after.ValidUntil} {
		if limit.Before(result.ValidUntil) {
			result.ValidUntil = limit
		}
	}
	if !now.Before(result.ValidUntil) {
		return fail()
	}
	result.Schema = "HostApplicationRotationRecoveryV1"
	result.OperationID = s.request.request.Review.OperationID
	result.RequestSHA256 = s.request.SHA256()
	result.AuthorizationSHA256 = s.native.proof.SHA256()
	result.AutomationSHA256 = records.Digest
	result.ObservedAt = now
	// All fields are values: returning a report does not expose a mutable alias
	// to the observation retained for subsequent authenticated byte evidence.
	s.retainRecovery(result, d.desired)
	return result, nil
}

// This read-only composition is independently testable. Production supplies
// only the concrete enrolled native reader above; no caller-injected callback
// can acquire retained session custody or mutation permission.
func readApplicationRotationRecovery(ctx context.Context, desired host.PBMStorageConfiguration, id hostmongo.Identity, original hostmongo.BackupSnapshot, span time.Duration, reader applicationRecoveryReader, clock func() time.Time) (ApplicationRotationRecoveryObservation, error) {
	fail := func() (ApplicationRotationRecoveryObservation, error) {
		return ApplicationRotationRecoveryObservation{}, ErrApplicationRotationRequest
	}
	if ctx == nil || ctx.Err() != nil || reader == nil || clock == nil || span < time.Minute || span > 24*time.Hour || original.Name == "" || original.OperationID == "" || original.ConfigurationSHA256 != desired.SHA256() || reader.Recheck(ctx) != nil {
		return fail()
	}
	var primaryAt, agentAt, earliest time.Time
	var storage hostmongo.PBMStorageSnapshot
	health, err := readConfiguredDatabaseHealth(ctx, id, nil, host.Secret{}, desired,
		func(ctx context.Context, _ hostmongo.Identity, _ []byte, _ host.Secret) (hostmongo.PrimarySnapshot, error) {
			value, err := reader.Primary(ctx)
			primaryAt = value.ObservedAt
			return value, err
		},
		func(ctx context.Context, _ hostmongo.Identity, _ []byte, _ host.Secret) (hostmongo.Snapshot, error) {
			value, err := reader.Agent(ctx)
			agentAt = value.ObservedAt
			return value, err
		},
		func(ctx context.Context, _ hostmongo.Identity, _ []byte, _ host.Secret, _ host.PBMStorageConfiguration) (hostmongo.PBMStorageSnapshot, error) {
			value, err := reader.ObservePBMStorage(ctx)
			if earliest.IsZero() {
				earliest = value.ObservedAt
			}
			storage = value
			return value, err
		}, clock)
	if err != nil || !health.PrimaryAvailable || !health.PBMAgentAvailable || !health.PBMStorageReachable || !health.PBMStorageConfigured {
		return fail()
	}
	backup := hostmongo.BackupIdentity{Name: original.Name, OperationID: original.OperationID}
	windowEnd, err := reader.WindowEnd(ctx, backup)
	window := windowEnd.Window
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	bridge, err := reader.Bridge(ctx, backup)
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	last, err := reader.ObservePBMStorage(ctx)
	if err != nil || ctx.Err() != nil || reader.Recheck(ctx) != nil {
		return fail()
	}
	now := clock().UTC()
	input := PITRVerificationInput{original, bridge, window}
	if ctx.Err() != nil || !matchesResumedStorage(storage, last, now) ||
		!windowEnd.MatchesBackup(original, id.ReplicaSet, now) ||
		last.ObservedAt.Before(bridge.ObservedAt) || !timestampAtLeast(last.ClusterTime, window.ClusterTime) ||
		!timestampAtLeast(window.End, storage.Epoch) ||
		!validApplicationRecoveryInput(input, id.ReplicaSet, health.ObservedAt, span, now) ||
		!databaseHealthFresh(primaryAt, now) || !databaseHealthFresh(agentAt, now) || !databaseHealthFresh(earliest, now) {
		return fail()
	}
	// Later reads must not reset the age of earlier health/configuration reads.
	until := earliest.Add(30 * time.Second)
	for _, at := range []time.Time{primaryAt, agentAt, window.ObservedAt, bridge.ObservedAt, last.ObservedAt} {
		if limit := at.Add(30 * time.Second); limit.Before(until) {
			until = limit
		}
	}
	if !now.Before(until) {
		return fail()
	}
	return ApplicationRotationRecoveryObservation{Health: health, Storage: last, RecoveryInput: input, WindowEnd: windowEnd, ObservedAt: now, ValidUntil: until}, nil
}

func validApplicationRecoveryInput(input PITRVerificationInput, replica string, healthAt time.Time, span time.Duration, now time.Time) bool {
	w, b := input.Window, input.Bridge
	if span < time.Minute || span > 24*time.Hour || !w.MatchesBackup(input.Completed, replica, now) || !b.MatchesBackup(input.Completed, replica, now) ||
		!b.Found || w.Chunks < 1 || w.Bytes < b.Size || !timestampAtLeast(w.End, b.End) || w.ObservedAt.Before(healthAt) || b.ObservedAt.Before(w.ObservedAt) {
		return false
	}
	// Match the existing PITR-health allowance: configured slice span plus five
	// minutes, measured against MongoDB's bracketed clock, never wall-clock now.
	lag := int64(w.ClusterTime.Seconds) - int64(w.End.Seconds)
	return lag >= 0 && lag <= int64((span+5*time.Minute)/time.Second)
}
