// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// escrowWriteCheck binds provider metadata to the authenticated host receipt
// and the original secret parents. Hashes of secret values remain host claims;
// this readback never accesses a secret value or claims recovery acceptance.
type escrowWriteCheck struct {
	data    []byte
	digest  string
	journal *deploymentWriteJournalFiles
}

func (s *deploymentHostSession) observeEscrowWrite(ctx context.Context, receiptRaw []byte) (escrowWriteCheck, error) {
	fail := func() (escrowWriteCheck, error) { return escrowWriteCheck{}, errDeploymentHostSession }
	var receipt hostoperation.EscrowWriteReceipt
	if ctx == nil || ctx.Err() != nil || s == nil || s.access == nil || s.access.p == nil || json.Unmarshal(receiptRaw, &receipt) != nil || !receipt.Complete || receipt.ControllerVerified || len(receipt.Versions) != 4 {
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
	if receipt.Schema != "HostEscrowWriteV1" || receipt.ConfigurationSHA256 != p.escrow.desired.SHA256() || receipt.StartedAt.IsZero() || receipt.StartedAt.After(started) {
		return fail()
	}
	request := EscrowVersionRequest{Configuration: p.escrow.configuration, StartedAt: receipt.StartedAt}
	for _, version := range receipt.Versions {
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
	observation, err := c.ObserveEscrowVersions(ctx, common.account, request)
	if err != nil {
		return fail()
	}
	versions, err := escrowObservedVersions(observation)
	if err != nil || !escrowWriteMetadataMatches(receipt, versions) {
		return fail()
	}
	ended := c.clock().UTC()
	if ctx.Err() != nil || ended.Before(started) || !ended.Before(started.Add(c.evidenceTTL)) || !observation.FreshAt(ended) {
		return fail()
	}
	data, err := json.Marshal(struct {
		Schema, ReceiptSHA256 string
		Parents, Versions     json.RawMessage
	}{"DeploymentHostEscrowReadbackV1", backupHash(receiptRaw), parents, observation.JSON()})
	if err != nil {
		return fail()
	}
	return escrowWriteCheck{data: data, digest: backupHash(data)}, nil
}

func escrowWriteMetadataMatches(receipt hostoperation.EscrowWriteReceipt, metadata []escrowVersionMetadata) bool {
	if len(receipt.Versions) != 4 || len(metadata) != 4 {
		return false
	}
	expected := make(map[string]hostoperation.EscrowVersionWrite, 4)
	for _, version := range receipt.Versions {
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
func (o *escrowWriteCheck) retain(j *deploymentWriteJournalFiles) bool {
	if o == nil || j == nil {
		return false
	}
	record, ok := j.records["escrow-versions"]
	if !ok {
		return false
	}
	o.journal = &deploymentWriteJournalFiles{directory: j.directory, directoryInfo: j.directoryInfo, prefix: j.prefix, records: map[string]deploymentLockJournalFile{"escrow-versions": record}}
	return o.valid()
}

func (o *escrowWriteCheck) valid() bool {
	return o != nil && o.journal != nil && o.digest != "" && backupHash(o.data) == o.digest && bytes.Equal(o.journal.records["escrow-versions"].data, o.data) && o.journal.unchanged()
}
