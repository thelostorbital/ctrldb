// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// OwnershipEvidence is a short-lived observation issued by the active owner
// after renewal and exact provider readback. It cannot be reconstructed from a
// saved lock or a matching name. It proves ownership only, not plan approval,
// target custody, permissions, or authority to dispatch a host operation.
type OwnershipEvidence struct {
	handle                 BootstrapLockHandleV2
	observedAt, validUntil time.Time
	document               []byte
	digest                 string
}

func (e OwnershipEvidence) SHA256() string        { return e.digest }
func (e OwnershipEvidence) JSON() []byte          { return bytes.Clone(e.document) }
func (e OwnershipEvidence) Record() LockRecordV2  { return detachOwnershipHandle(e.handle).Record }
func (e OwnershipEvidence) ObservedAt() time.Time { return e.observedAt }
func (e OwnershipEvidence) ValidUntil() time.Time { return e.validUntil }
func (e OwnershipEvidence) FreshAt(now time.Time) bool {
	return e.digest != "" && !now.Before(e.observedAt) && now.Before(e.validUntil)
}

// ObserveOwnership serializes with renewals/release. It returns evidence of a
// verified renewal and exact provider readback: the newest one while it is at
// most OwnershipEvidenceReuse old, otherwise a new one. A saved snapshot is
// never sufficient to issue this evidence.
func (m *OwnershipManager) ObserveOwnership(ctx context.Context) (OwnershipEvidence, error) {
	response, err := m.request(ctx, operationObserve, BootstrapLockHandleV2{})
	return response.evidence, err
}

func (r *ownershipRuntime) observeOwnership(ctx context.Context) (OwnershipEvidence, error) {
	fail := func() (OwnershipEvidence, error) {
		return OwnershipEvidence{}, invalidBootstrapRecord("ownership evidence readback")
	}
	if r.mode != ownershipLockV2 {
		return fail()
	}
	started := r.clock().UTC()
	if e := r.evidence; e.FreshAt(started) && started.Sub(e.observedAt) < OwnershipEvidenceReuse && e.handle.Descriptor == r.lock.Descriptor && bytes.Equal(e.handle.Bytes, r.lock.Bytes) && ctx.Err() == nil {
		return e, nil
	}
	renewed, err := r.renew(ctx, started)
	if err != nil {
		return OwnershipEvidence{}, err
	}
	observed, err := r.lockStore.ReadExact(ctx)
	if err != nil {
		return OwnershipEvidence{}, err
	}
	// Compare every representation, including the provider incarnation. Do not
	// accept a matching acquisition ID with altered bytes or decoded fields.
	_, encoded, err := SealLockRecordV2(observed.Record)
	if err != nil || observed.Descriptor != renewed.Descriptor || observed.SHA256 != renewed.SHA256 || observed.SHA256 != observed.Record.RecordSHA256 || !bytes.Equal(encoded, observed.Bytes) || !bytes.Equal(observed.Bytes, renewed.Bytes) {
		return fail()
	}
	// The evidence starts at the heartbeat the verified renewal wrote: the
	// provider accepted that exact record after it, from our own generation.
	heartbeat := observed.Record.HeartbeatAt
	if heartbeat == nil || heartbeat.Before(started) {
		return fail()
	}
	started = heartbeat.UTC()
	until := started.Add(ownershipEvidenceLifetime)
	for _, limit := range []*time.Time{observed.Record.LeaseUntil, observed.Record.AuthorizationValidUntil} {
		if limit == nil {
			return fail()
		}
		if limit.Before(until) {
			until = *limit
		}
	}
	now := r.clock().UTC()
	if ctx.Err() != nil || now.Before(started) || !now.Before(until) {
		return fail()
	}
	document, err := json.Marshal(struct {
		Schema     string                     `json:"schema"`
		Descriptor ProviderObjectDescriptorV1 `json:"descriptor"`
		Record     json.RawMessage            `json:"record"`
		ObservedAt time.Time                  `json:"observedAt"`
		ValidUntil time.Time                  `json:"validUntil"`
	}{"EnvironmentOwnershipEvidenceV1", observed.Descriptor, encoded, started, until})
	if err != nil {
		return fail()
	}
	digest := sha256.Sum256(document)
	r.evidence = OwnershipEvidence{detachOwnershipHandle(observed), started, until, document, hex.EncodeToString(digest[:])}
	return r.evidence, nil
}

// Actor state never shares mutable slices or pointers with API callers.
func detachOwnershipHandle(h BootstrapLockHandleV2) BootstrapLockHandleV2 {
	h.Bytes = bytes.Clone(h.Bytes)
	h.Record.Readers = append([]string{}, h.Record.Readers...)
	if h.Record.Holder != nil {
		v := *h.Record.Holder
		h.Record.Holder = &v
	}
	if h.Record.Client != nil {
		v := *h.Record.Client
		h.Record.Client = &v
	}
	for _, p := range []**time.Time{&h.Record.AcquiredAt, &h.Record.HeartbeatAt, &h.Record.LeaseUntil, &h.Record.AuthorizationValidUntil} {
		if *p != nil {
			v := **p
			*p = &v
		}
	}
	return h
}
