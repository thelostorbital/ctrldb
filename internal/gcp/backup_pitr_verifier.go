// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

type pitrByteVerifier struct {
	client   *ReadClient
	account  string
	request  BackupDenyRequest
	bucket   control.BucketDescriptor
	maxBytes int64
	replica  string
}

// NewPITRByteVerifier binds the concrete SDK reader to the original home bucket
// and an explicit per-object byte cap. The caller must supply creation custody
// and a read-cost budget; this constructor grants no mutation or cleanup power.
func (c *ReadClient) NewPITRByteVerifier(account string, request BackupDenyRequest, bucket control.BucketDescriptor, maxBytes int64) (hostoperation.PITRByteVerifier, error) {
	target, err := backupTarget(request)
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || !accountPattern.MatchString(account) || err != nil || request.Class != BackupHome || bucket.Identity.Name != target.bucket || maxBytes <= 0 {
		return nil, errBackupDeny
	}
	var m struct {
		Spec struct{ MongoDB struct{ ReplicaSet string } }
	}
	if json.Unmarshal(request.Configuration.Manifest().JSON(), &m) != nil || m.Spec.MongoDB.ReplicaSet == "" {
		return nil, errBackupDeny
	}
	return &pitrByteVerifier{c, account, request, bucket, maxBytes, m.Spec.MongoDB.ReplicaSet}, nil
}
func (v *pitrByteVerifier) VerifyPITRBytes(ctx context.Context, input hostoperation.PITRVerificationInput) (hostoperation.PITRByteVerification, error) {
	fail := func() (hostoperation.PITRByteVerification, error) {
		return hostoperation.PITRByteVerification{}, errBackupDeny
	}
	if v == nil || v.client == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := v.client.clock().UTC()
	w, b := input.Window, input.Bridge
	if !w.MatchesBackup(input.Completed, v.replica, started) || w.Chunks == 0 || w.Bytes < b.Size || w.End.Seconds < b.End.Seconds || w.End.Seconds == b.End.Seconds && w.End.Increment < b.End.Increment {
		return fail()
	}
	ttl := v.client.evidenceTTL
	if ttl > hostoperation.MaxPITRByteProofLifetime {
		ttl = hostoperation.MaxPITRByteProofLifetime
	}
	// The bridge is judged at the later of the two host reports. Deployment
	// reports the bridge first and the window after it; maintenance and resume
	// read the window first. The window was checked against the current clock
	// above, so a bridge observed after it is at least as fresh.
	bindingAt := w.ObservedAt
	if b.ObservedAt.After(bindingAt) {
		bindingAt = b.ObservedAt
	}
	ctx, cancel := context.WithTimeout(ctx, ttl)
	defer cancel()
	observed, err := v.client.VerifyBackupPITRBytes(ctx, v.account, v.request, v.bucket, input.Completed, input.Bridge, bindingAt, v.maxBytes)
	if err != nil {
		return fail()
	}
	descriptor, err := json.Marshal(observed.Metadata.Bucket)
	if err != nil {
		return fail()
	}
	m := observed.Metadata
	proof := hostoperation.PITRByteVerification{Schema: "PITRByteVerificationV1", InputSHA256: input.SHA256(), Bucket: m.Bucket.Identity.Name, BucketDescriptorSHA256: backupHash(descriptor), BucketSettingsSHA256: m.BucketSettingsSHA256, Object: m.Object, Generation: m.Generation, Metageneration: m.Metageneration, Size: m.Size, DecodedSize: observed.Decoded, CRC32C: m.CRC32C, SHA256: observed.SHA256, ObservedAt: m.ObservedAt, VerifiedAt: observed.VerifiedAt, ValidUntil: started.Add(ttl)}
	if ctx.Err() != nil || !proof.Matches(input, v.client.clock().UTC()) {
		return fail()
	}
	return proof, nil
}
