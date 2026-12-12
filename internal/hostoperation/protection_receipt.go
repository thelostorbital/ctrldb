// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

// ValidateEscrowReceipt checks a public host report against an already verified
// signed permit and its exact configuration. It is not independent provider
// readback or proof of recoverability. Valid partial reports are evidence only:
// they never authorize retry, another command, cleanup, or ownership release.
func (v *SignedEscrowProtection) ValidateEscrowReceipt(raw []byte, desired host.EscrowConfiguration, succeeded bool, now time.Time) error {
	if v == nil || len(v.evidence) == 0 || now.IsZero() || now.Location() != time.UTC || len(raw) == 0 || len(raw) > 16<<10 {
		return errEscrow
	}
	var r EscrowWriteReceipt
	if json.Unmarshal(raw, &r) != nil {
		return errEscrow
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, raw) {
		return errEscrow
	}
	// The native path can fail before it creates any receipt. Preserve that
	// explicit empty report only as failure, never as evidence of no mutation.
	empty, _ := json.Marshal(EscrowWriteReceipt{})
	if !succeeded && bytes.Equal(raw, empty) {
		return nil
	}
	p := v.permit
	if desired.ManifestRevision() != p.ManifestSHA256 || desired.SHA256() != p.ConfigurationSHA256 || r.Schema != "HostEscrowWriteV1" || r.ClaimSHA256 != p.ClaimSHA256 || r.ConfigurationSHA256 != p.ConfigurationSHA256 || r.ProtectionSHA256 != p.ProtectionSHA256 || r.ControllerVerified || r.Complete != succeeded || !reportTime(r.StartedAt, p.ObservedAt, p.ValidUntil, now) || r.Versions == nil {
		return errEscrow
	}
	targets := desired.Secrets()
	if len(targets) != 4 || len(r.Versions) > len(targets) || (succeeded && len(r.Versions) != len(targets)) {
		return errEscrow
	}
	previous := r.StartedAt
	for i, version := range r.Versions {
		parts := strings.Split(targets[i].Name, "/")
		if len(parts) != 4 {
			return errEscrow
		}
		prefix := "projects/" + p.ProjectNumber + "/secrets/" + parts[3] + "/versions/"
		suffix := strings.TrimPrefix(version.Version, prefix)
		number, err := strconv.ParseUint(suffix, 10, 64)
		if err != nil || number == 0 || strconv.FormatUint(number, 10) != suffix || !strings.HasPrefix(version.Version, prefix) || version.Key != targets[i].Key || !hashPattern.MatchString(version.SHA256) || !reportTime(version.AddedAt, previous, p.ValidUntil, now) || len(version.Etag) < 3 || len(version.Etag) > 256 || version.Etag[0] != '"' || version.Etag[len(version.Etag)-1] != '"' || strings.ContainsAny(version.Etag, "\r\n\t") {
			return errEscrow
		}
		previous = version.AddedAt
	}
	return nil
}

// ValidateStorageReceipt validates host-reported insert/readback identity. The
// authority must still verify protection independently and persist the report;
// a matching public receipt alone cannot prove usable backups or completion.
func (v *SignedPBMStorageProtection) ValidateStorageReceipt(raw []byte, desired host.PBMStorageConfiguration, succeeded bool, now time.Time) error {
	if v == nil || len(v.evidence) == 0 || now.IsZero() || now.Location() != time.UTC || len(raw) == 0 || len(raw) > 16<<10 {
		return errStoragePermit
	}
	var r PBMStorageReceipt
	if json.Unmarshal(raw, &r) != nil {
		return errStoragePermit
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, raw) {
		return errStoragePermit
	}
	if r.FailureStage != "" && (succeeded || !validStorageFailureStage(r.FailureStage)) {
		return errStoragePermit
	}
	// A stage does not turn an empty or partial failure report into success.
	r.FailureStage = ""
	if !succeeded && r == (PBMStorageReceipt{}) {
		return nil
	}
	p := v.permit
	i, o := r.Intent, r.Observed
	if desired.ManifestRevision() != p.Request.ManifestSHA256 || desired.SHA256() != p.Request.ConfigurationSHA256 || r.Schema != "HostPBMStorageV1" || r.ClaimSHA256 != p.Request.ClaimSHA256 || r.ContainerID != p.Request.ContainerID || r.ProtectionSHA256 != p.ProtectionSHA256 || !validStorageIntent(i, desired) || o.ConfigID != i.ConfigID || o.DocumentSHA256 != i.DocumentSHA256 || o.ConfigurationSHA256 != i.ConfigurationSHA256 || o.ManifestSHA256 != i.ManifestSHA256 || o.Epoch != i.Epoch || !reportTime(o.ObservedAt, p.ObservedAt, p.ValidUntil, now) {
		return errStoragePermit
	}
	if o.ClusterTime.Seconds < o.Epoch.Seconds || (o.ClusterTime.Seconds == o.Epoch.Seconds && o.ClusterTime.Increment < o.Epoch.Increment) || int64(o.ClusterTime.Seconds) < o.ObservedAt.Unix()-30 || int64(o.ClusterTime.Seconds) > o.ObservedAt.Unix()+30 {
		return errStoragePermit
	}
	return nil
}
func reportTime(at, lower, upper, now time.Time) bool {
	return !at.IsZero() && at.Location() == time.UTC && !at.Before(lower) && at.Before(upper) && !at.After(now)
}
