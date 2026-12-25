// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// escrowWriteCheck binds provider metadata to the authenticated host receipt
// and the original secret parents. Hashes of secret values remain host claims;
// this readback never accesses a secret value or claims recovery acceptance.
type escrowWriteCheck struct {
	data    []byte
	digest  string
	journal *deploymentWriteJournalFiles
	key     string
}

// observeEscrowClaims observes metadata only. The caller supplies claims from
// authenticated host results; this cannot establish credential recoverability.
func (s *deploymentHostSession) observeEscrowClaims(ctx context.Context, configuration string, firstStarted time.Time, claims []hostoperation.EscrowVersionWrite, evidence []byte, single bool) (escrowWriteCheck, error) {
	fail := func() (escrowWriteCheck, error) { return escrowWriteCheck{}, errDeploymentHostSession }
	if ctx == nil || ctx.Err() != nil || s == nil || s.access == nil || s.access.p == nil {
		return fail()
	}
	p := s.access.p
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.escrow == nil || p.owner == nil || p.owner.store == nil || p.owner.store.read == nil || p.owner.storage.gate == nil {
		return fail()
	}
	c := p.owner.store.read
	if c.evidenceTTL <= 0 || c.clock == nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	started := c.clock().UTC()
	if configuration != p.escrow.desired.SHA256() || firstStarted.IsZero() || firstStarted.After(started) {
		return fail()
	}
	request := EscrowVersionRequest{Configuration: p.escrow.configuration, StartedAt: firstStarted}
	for _, version := range claims {
		request.Versions = append(request.Versions, EscrowVersionClaim{Key: version.Key, Version: version.Version, HostReportedSHA256: version.SHA256})
	}
	common := commandContext{account: s.access.inputs.Account, project: s.access.inputs.Project, projectNumber: p.owner.storage.gate.guard.ProjectNumber}
	// These parents and grants were created and read back by this operation.
	// Reuse their original custody; only the newly written versions need new
	// provider observations here.
	sinks := p.escrow.Sinks()
	if len(sinks) != 4 {
		return fail()
	}
	var parts []json.RawMessage
	for _, sink := range sinks {
		metadata, err := p.readOriginalEscrowSecret(ctx, common, sink.Key)
		recorded, known := p.escrow.policies[sink.Key]
		if err != nil || !known {
			return fail()
		}
		if _, err := iamParsePolicy(recorded); err != nil {
			return fail()
		}
		part, err := json.Marshal(struct {
			Key          string
			Metadata     json.RawMessage
			PolicySHA256 string
		}{sink.Key, metadata, backupHash(recorded)})
		if err != nil {
			return fail()
		}
		parts = append(parts, part)
	}
	parents, err := json.Marshal(parts)
	if err != nil {
		return fail()
	}
	observe := c.ObserveEscrowVersions
	if single {
		observe = c.ObserveEscrowStepVersion
	}
	observation, err := observe(ctx, common.account, request)
	if err != nil {
		return fail()
	}
	versions, err := escrowReadbackVersions(observation, single)
	if err != nil || !escrowClaimsMetadataMatches(claims, versions) {
		return fail()
	}
	ended := c.clock().UTC()
	if ctx.Err() != nil || ended.Before(started) || !ended.Before(started.Add(c.evidenceTTL)) || !observation.FreshAt(ended) {
		return fail()
	}
	data, err := json.Marshal(struct {
		Schema, ReceiptSHA256 string
		Parents, Versions     json.RawMessage
	}{"DeploymentHostEscrowReadbackV1", backupHash(evidence), parents, observation.JSON()})
	if err != nil {
		return fail()
	}
	return escrowWriteCheck{data: data, digest: backupHash(data)}, nil
}

func escrowClaimsMetadataMatches(claims []hostoperation.EscrowVersionWrite, metadata []escrowVersionMetadata) bool {
	if len(claims) == 0 || len(claims) != len(metadata) {
		return false
	}
	expected := make(map[string]hostoperation.EscrowVersionWrite, len(claims))
	for _, version := range claims {
		if _, duplicate := expected[version.Key]; duplicate {
			return false
		}
		expected[version.Key] = version
	}
	for _, observed := range metadata {
		version, found := expected[observed.Key]
		if !found || version.Version != observed.Version || version.Etag != observed.Etag || !version.AddedAt.Equal(observed.CreatedAt) || version.SHA256 != observed.HostReportedSHA256 {
			return false
		}
		delete(expected, observed.Key)
	}
	return len(expected) == 0
}

// Retain a separate immutable journal view: collection may append unrelated
// session records while inline ownership checks verify this record locally.
func (o *escrowWriteCheck) retainKey(j *deploymentWriteJournalFiles, key string) bool {
	if o == nil || j == nil {
		return false
	}
	record, ok := j.records[key]
	if !ok {
		return false
	}
	o.key = key
	o.journal = &deploymentWriteJournalFiles{directory: j.directory, directoryInfo: j.directoryInfo, prefix: j.prefix, records: map[string]deploymentLockJournalFile{key: record}}
	return o.valid()
}

func (o *escrowWriteCheck) valid() bool {
	return o != nil && o.journal != nil && o.key != "" && o.digest != "" && backupHash(o.data) == o.digest && bytes.Equal(o.journal.records[o.key].data, o.data) && o.journal.unchanged()
}

// protectionKey keeps consumed permits and authenticated receipts distinct.
// Caller holds s.mu; only successful durable readback advances escrowStep.
func (s *deploymentHostSession) protectionKey(kind string) string {
	if kind == "storage" {
		steps := hostoperation.PBMStorageSteps()
		if s.storageStep < 0 || s.storageStep >= len(steps) {
			return "storage.complete"
		}
		return "storage." + steps[s.storageStep]
	}
	if kind != "escrow" {
		return kind
	}
	steps := hostoperation.EscrowSteps()
	if s.escrowStep < 0 || s.escrowStep >= len(steps) {
		return "escrow.complete"
	}
	return "escrow." + steps[s.escrowStep]
}

// observeEscrowProgress retains the original permits, receipts, and prior
// readbacks. A final aggregate uses the first write's start time, never the
// later seal's authority window, to check all four provider version identities.
func (s *deploymentHostSession) observeEscrowProgress(ctx context.Context) (escrowWriteCheck, error) {
	fail := func() (escrowWriteCheck, error) { return escrowWriteCheck{}, errDeploymentHostSession }
	if s == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	type entry struct {
		Permit   json.RawMessage
		Receipt  json.RawMessage
		Readback json.RawMessage
	}
	s.mu.Lock()
	index := s.escrowStep
	if index < 0 || index >= len(hostoperation.EscrowSteps()) || len(s.escrowChecks) != index {
		s.mu.Unlock()
		return fail()
	}
	entries := make([]entry, index+1)
	for i := range entries {
		key := "escrow." + hostoperation.EscrowSteps()[i]
		entries[i] = entry{Permit: bytes.Clone(s.issued[key]), Receipt: bytes.Clone(s.verified[key])}
		if i < index {
			if !s.escrowChecks[i].valid() {
				s.mu.Unlock()
				return fail()
			}
			entries[i].Readback = bytes.Clone(s.escrowChecks[i].data)
		}
	}
	s.mu.Unlock()
	var claims []hostoperation.EscrowVersionWrite
	var firstStarted, previousCompleted time.Time
	var configuration, claim, previous string
	for i, e := range entries {
		var p hostoperation.EscrowStepProtectionPermit
		var r hostoperation.EscrowStepReceipt
		if json.Unmarshal(e.Permit, &p) != nil || json.Unmarshal(e.Receipt, &r) != nil {
			return fail()
		}
		canonical, err := json.Marshal(r)
		if err != nil || !bytes.Equal(canonical, e.Receipt) || r.Schema != "HostEscrowStepWriteV1" || !r.Complete || p.Schema != "HostEscrowStepProtectionV1" || p.Step != hostoperation.EscrowSteps()[i] || r.Step != p.Step || r.PreviousReceiptSHA256 != previous || p.PreviousReceiptSHA256 != previous || r.PermitSHA256 != backupHash(e.Permit) || r.ClaimSHA256 != p.Protection.ClaimSHA256 || r.ConfigurationSHA256 != p.Protection.ConfigurationSHA256 || r.StartedAt.IsZero() || r.StartedAt.Before(p.Protection.ObservedAt) || r.CompletedAt.Before(r.StartedAt) || !r.CompletedAt.Before(p.Protection.ValidUntil) || p.Protection.ObservedAt.Before(previousCompleted) {
			return fail()
		}
		if i == 0 {
			firstStarted, configuration, claim = r.StartedAt, r.ConfigurationSHA256, r.ClaimSHA256
		}
		if r.ConfigurationSHA256 != configuration || r.ClaimSHA256 != claim {
			return fail()
		}
		if i < 4 {
			if r.Version == nil || r.Version.Key != p.Step {
				return fail()
			}
			claims = append(claims, *r.Version)
		} else if r.Version != nil {
			return fail()
		}
		previous, previousCompleted = backupHash(e.Receipt), r.CompletedAt
	}
	evidence, err := json.Marshal(struct {
		Schema string
		Steps  []entry
	}{"DeploymentHostEscrowSequenceV1", entries})
	if err != nil {
		return fail()
	}
	single := index < 4
	if single {
		claims = claims[len(claims)-1:]
		var r hostoperation.EscrowStepReceipt
		if json.Unmarshal(entries[index].Receipt, &r) != nil {
			return fail()
		}
		firstStarted = r.StartedAt
	}
	check, err := s.observeEscrowClaims(ctx, configuration, firstStarted, claims, evidence, single)
	if err != nil {
		return fail()
	}
	// Keep the evidence itself, not only a hash of an otherwise unavailable
	// sequence, in the immutable readback record.
	data, err := json.Marshal(struct {
		Schema                string
		Sequence, Observation json.RawMessage
	}{"DeploymentHostEscrowSequenceReadbackV1", evidence, check.data})
	if err != nil {
		return fail()
	}
	return escrowWriteCheck{data: data, digest: backupHash(data)}, nil
}

// Keep the complete-access observer strict: partial metadata is accepted only
// by the individual-step readback path with its distinct schema.
func escrowReadbackVersions(observation EscrowVersionObservation, single bool) ([]escrowVersionMetadata, error) {
	if !single {
		return escrowObservedVersions(observation)
	}
	var wire struct {
		Schema   string                  `json:"schema"`
		Versions []escrowVersionMetadata `json:"versions"`
	}
	if len(observation.data) == 0 || backupHash(observation.data) != observation.digest || json.Unmarshal(observation.data, &wire) != nil || wire.Schema != "EscrowStepVersionMetadataV1" || len(wire.Versions) != 1 {
		return nil, errEscrowVersions
	}
	return wire.Versions, nil
}
