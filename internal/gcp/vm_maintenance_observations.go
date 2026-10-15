// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"
)

var errVMMaintenanceObservations = errors.New("VM maintenance review does not match fresh resource and host observations")

// originalVMMaintenanceObservations binds the proposed review to one fresh
// provider/guest snapshot. Its resource digest is a review input, not a durable
// assertion that the cloud and host will remain unchanged. Execution must read
// them again under the approved owner before any service or VM effect.
type originalVMMaintenanceObservations struct {
	historyDigest, draftDigest, resourceSHA string
	recovery                                originalVMMaintenanceRecovery
	compute                                 originalVMMaintenanceCompute
	quiescence                              originalVMMaintenanceQuiescence
	validUntil                              time.Time
	document                                []byte
}

func (v originalVMMaintenanceObservations) JSON() []byte { return bytes.Clone(v.document) }

// The snapshot deliberately records the evidence of the particular review,
// including its short-lived host authentication. It must not be compared to a
// later observation byte-for-byte; that observation has its own timestamps.
func originalMaintenanceResourceSnapshot(b *diskGrowthBasis, recovery originalVMMaintenanceRecovery, compute originalVMMaintenanceCompute, host originalVMMaintenanceQuiescence) ([]byte, string, error) {
	if b == nil || b.source == nil || b.recovery == nil || !storageSHA256Pattern.MatchString(recovery.routeSHA) ||
		!storageSHA256Pattern.MatchString(recovery.protectionSHA) || !storageSHA256Pattern.MatchString(compute.instanceSHA) ||
		!storageSHA256Pattern.MatchString(host.documentSHA) || backupHash(host.document) != host.documentSHA {
		return nil, "", errVMMaintenanceObservations
	}
	raw, err := json.Marshal(struct {
		Schema, SourceSHA256, RecoverySHA256, RecoveryRecordsSHA256         string
		InstanceSHA256, RouteSHA256, ProtectionSHA256, HostInspectionSHA256 string
		Host                                                                HostDiskTarget
		Boot, Data                                                          HostDiskCapacity
		InstanceObservedAt, InstanceValidUntil                              time.Time
		RecoveryObservedAt, RecoveryValidUntil                              time.Time
		HostObservedAt, HostValidUntil                                      time.Time
	}{
		"OriginalVMMaintenanceResourceObservationV1", b.sourceSHA, b.recovery.digest, b.recoveryRecordsSHA,
		compute.instanceSHA, recovery.routeSHA, recovery.protectionSHA, host.documentSHA,
		compute.capacity.Attachment().Target(), compute.capacity.Boot(), compute.capacity.Data(),
		compute.observedAt, compute.validUntil, recovery.observedAt, recovery.validUntil,
		host.observedAt, host.validUntil,
	})
	if err != nil {
		return nil, "", errVMMaintenanceObservations
	}
	return raw, backupHash(raw), nil
}

func bindOriginalVMMaintenanceObservations(h *originalVMMaintenanceHistory, recovery originalVMMaintenanceRecovery, compute originalVMMaintenanceCompute, host originalVMMaintenanceQuiescence, now time.Time) (originalVMMaintenanceObservations, error) {
	fail := func() (originalVMMaintenanceObservations, error) {
		return originalVMMaintenanceObservations{}, errVMMaintenanceObservations
	}
	draft, ok := h.observationDraft(now)
	if !ok || !recovery.current(draft, now) || !compute.current(draft, now) || !host.current(h.basis, now) ||
		h.review.ServiceEvidenceSHA256 != host.RecordsSHA256() {
		return fail()
	}
	document, digest, err := originalMaintenanceResourceSnapshot(h.basis, recovery, compute, host)
	if err != nil || h.review.ResourceObservationSHA256 != digest {
		return fail()
	}
	until := h.review.ValidUntil
	for _, bound := range []time.Time{recovery.validUntil, compute.validUntil, host.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !now.Before(until) {
		return fail()
	}
	v := originalVMMaintenanceObservations{h.digest, draft.digest, digest, recovery, compute, host, until, document}
	if !v.current(h, now) {
		return fail()
	}
	return v, nil
}

func (v originalVMMaintenanceObservations) current(h *originalVMMaintenanceHistory, now time.Time) bool {
	draft, ok := h.observationDraft(now)
	if !ok || !now.Before(v.validUntil) || v.historyDigest != h.digest || v.draftDigest != draft.digest ||
		!v.recovery.current(draft, now) || !v.compute.current(draft, now) || !v.quiescence.current(h.basis, now) ||
		h.review.ServiceEvidenceSHA256 != v.quiescence.RecordsSHA256() {
		return false
	}
	document, digest, err := originalMaintenanceResourceSnapshot(h.basis, v.recovery, v.compute, v.quiescence)
	return err == nil && digest == v.resourceSHA && digest == h.review.ResourceObservationSHA256 && bytes.Equal(document, v.document)
}
