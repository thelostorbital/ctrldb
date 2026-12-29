// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// Called after a real authenticated two-sample SSH exchange, with only provider
// and PITR byte reads substituted. Provider acquisition has separate fixtures.
func checkRotationRetirementEvidence(t *testing.T, session *ApplicationRotationHost, published ApplicationPublishedSecret, f applicationRotationDraftFixture, send func(string, []byte, func(context.Context, hostoperation.ApplicationRotationCommandResult) error) (hostoperation.ApplicationRotationCommandResult, error), graceFault string) bool {
	t.Helper()
	accept := func(context.Context, hostoperation.ApplicationRotationCommandResult) error { return nil }
	retained := session.state.handover
	if _, err := send("recovery", nil, accept); err != nil || session.state.handover != retained || session.state.restart != nil {
		t.Fatal("recovery lost handover", err)
	}
	now := time.Now().UTC()
	request, err := published.secretRequest(f.history, now)
	if err != nil {
		t.Fatal(err)
	}
	var record applicationPublishedSecretRecord
	if !canonicalGrowthRecord(published.data, &record) {
		t.Fatal("publication")
	}
	var metadata map[string]any
	if json.Unmarshal(f.secret.metadata.data, &metadata) != nil {
		t.Fatal("metadata")
	}
	state := applicationSecretState{Sink: escrowSinkMetadata{Identity: request.Original}, LatestVersion: record.PublishedVersion.Version}
	for i, claim := range request.EnabledVersions {
		_, canonical, valid := escrowVersionIdentity(claim.Version, request.Original.Name, f.history.source.number)
		if !valid {
			t.Fatal("version")
		}
		created := record.PreviousVersion.AddedAt
		if i == 1 {
			created = record.PublishedVersion.AddedAt
		}
		state.Enabled = append(state.Enabled, escrowVersionMetadata{Key: claim.Key, Version: canonical, HostReportedSHA256: claim.HostReportedSHA256, CreatedAt: created})
	}
	encode := func(secret ApplicationSecretAccessObservation, state applicationSecretState) ApplicationSecretAccessObservation {
		raw, _ := json.Marshal(state)
		metadata["state"], metadata["stateSHA256"] = state, backupHash(raw)
		secret.metadata.stateSHA = backupHash(raw)
		secret.metadata.data, _ = json.Marshal(metadata)
		secret.metadata.digest = backupHash(secret.metadata.data)
		return secret
	}
	secret := f.secret
	secret.observedAt, secret.metadata.observedAt = now, now
	secret.validUntil, secret.metadata.validUntil = now.Add(time.Minute), now.Add(time.Minute)
	secret = encode(secret, state)
	if !secret.matchesPublished(f.history, published, now) {
		t.Fatal("valid two-version observation refused")
	}
	for _, fault := range []string{"missing-old", "missing-new", "duplicate", "latest-old", "old-hash", "new-hash", "created", "original", "expired", "digest", "configuration", "account", "number", "profile"} {
		t.Run("retirement-provider-"+fault, func(t *testing.T) {
			candidate := state
			candidate.Enabled = append([]escrowVersionMetadata(nil), state.Enabled...)
			bad := secret
			switch fault {
			case "missing-old":
				candidate.Enabled = candidate.Enabled[1:]
			case "missing-new":
				candidate.Enabled = candidate.Enabled[:1]
			case "duplicate":
				candidate.Enabled[1] = candidate.Enabled[0]
			case "latest-old":
				candidate.LatestVersion = candidate.Enabled[0].Version
			case "old-hash":
				candidate.Enabled[0].HostReportedSHA256 = strings.Repeat("f", 64)
			case "new-hash":
				candidate.Enabled[1].HostReportedSHA256 = strings.Repeat("f", 64)
			case "created":
				candidate.Enabled[1].CreatedAt = candidate.Enabled[1].CreatedAt.Add(time.Nanosecond)
			case "original":
				candidate.Sink.Identity.CreatedAt = candidate.Sink.Identity.CreatedAt.Add(time.Nanosecond)
			case "expired":
				bad.validUntil = now
			case "digest":
				bad.digest = strings.Repeat("f", 64)
			}
			bad = encode(bad, candidate)
			fields := map[string]string{"configuration": "configurationSHA256", "account": "account", "number": "projectNumber", "profile": "profile"}
			if field := fields[fault]; field != "" {
				var wire map[string]any
				_ = json.Unmarshal(bad.metadata.data, &wire)
				wire[field] = "foreign"
				bad.metadata.data, _ = json.Marshal(wire)
				bad.metadata.digest = backupHash(bad.metadata.data)
			}
			if bad.matchesPublished(f.history, published, now) {
				t.Fatal("mismatched provider observation accepted")
			}
		})
	}
	proof := f.proof
	proof.InputSHA256 = session.state.recovery.WindowEnd.SHA256()
	proof.ObservedAt, proof.VerifiedAt = time.Now().UTC(), time.Now().UTC()
	proof.ValidUntil = proof.ObservedAt.Add(time.Minute)
	if _, err := session.state.retirementSecretMatches(secret, time.Now().UTC()); err != nil {
		t.Fatal("retirement secret binding", err)
	}
	if !proof.Matches(session.state.recovery.WindowEnd, session.state.recovery.RecoveryInput.Completed, time.Now().UTC()) {
		t.Fatal("retirement byte fixture stale")
	}
	if _, err := session.state.draftRetirementEvidence(secret, proof, time.Now().UTC()); err != nil {
		t.Fatal("retirement draft binding", err)
	}

	for _, fault := range []string{"missing-recovery", "missing-handover", "changed-handover", "recovery-before-handover", "foreign-bytes", "stale-bytes", "old-secret", "expired-request", "changed-request"} {
		t.Run("retirement-draft-"+fault, func(t *testing.T) {
			source := session.state
			state := &applicationRotationHostState{history: source.history, public: source.public, signed: source.signed, request: source.request, recovery: source.recovery, handover: source.handover, until: source.until}
			candidate, bytes, at := secret, proof, time.Now().UTC()
			switch fault {
			case "missing-recovery":
				state.recovery = nil
			case "missing-handover":
				state.handover = nil
			case "changed-handover":
				h := *source.handover
				h.digest = strings.Repeat("f", 64)
				state.handover = &h
			case "recovery-before-handover":
				r := *source.recovery
				r.ObservedAt = source.handover.started.Add(-time.Nanosecond)
				state.recovery = &r
			case "foreign-bytes":
				bytes.Object = "foreign/" + source.recovery.WindowEnd.Chunk.File
			case "stale-bytes":
				bytes.ValidUntil = at
			case "old-secret":
				candidate.observedAt = source.request.IssuedAt.Add(-time.Nanosecond)
			case "expired-request":
				at = source.request.ValidUntil
			case "changed-request":
				state.request.ValidUntil = state.request.ValidUntil.Add(-time.Nanosecond)
			}
			value, err := state.draftRetirementEvidence(candidate, bytes, at)
			if err == nil || value != (hostoperation.ApplicationRotationRetirementEvidence{}) {
				t.Fatal("unbound retirement draft accepted")
			}
		})
	}
	// The object identity is unchanged; the retained fresh native recovery names it.
	reads := 0
	draft, err := collectApplicationRotationRetirementEvidence(context.Background(), session, secret, 10, func(ctx context.Context, h *ApplicationHistory, r hostoperation.ApplicationRotationRecoveryObservation, cap int64) (hostoperation.PITRWindowEndByteVerification, error) {
		reads++
		if h != f.history || r != *session.state.recovery || cap != 10 {
			t.Fatal("unretained byte target")
		}
		deadline, ok := ctx.Deadline()
		if !ok || deadline.After(r.ValidUntil) || deadline.After(session.state.until) {
			t.Fatal("extended byte deadline")
		}
		return proof, nil
	})
	if err != nil || reads != 1 || session.state.retirementCollected == nil || draft.HandoverSHA256 == "" || draft.PreviousVersion != record.PreviousVersion || draft.PublishedVersion != record.PublishedVersion || draft.SecretStateSHA256 == session.state.request.Review.SecretMetadataSHA256 {
		t.Fatal("retirement collection", err)
	}
	if session.state.request.Review.Lifecycle.RetirementMode == "after-grace" {
		signContext, cancel := context.WithCancel(context.Background())
		defer cancel()
		if graceFault == "grace-cancelled" {
			cancel()
		}
		signedGrant, err := session.SignCollectedGraceDelegation(signContext, draft, f.key)
		if graceFault == "grace-cancelled" {
			if err == nil || signedGrant != nil {
				t.Fatal("cancelled grace signing succeeded")
			}
			return false
		}
		var grantEnvelope hostoperation.ApplicationGraceDelegationEnvelope
		var grant hostoperation.ApplicationGraceDelegation
		if err != nil || !canonicalGrowthRecord(signedGrant, &grantEnvelope) || !canonicalGrowthRecord(grantEnvelope.Delegation, &grant) || !ed25519.Verify(f.key.Public().(ed25519.PublicKey), hostoperation.ApplicationGraceDelegationSigningBytes(grantEnvelope.Delegation), grantEnvelope.Signature) || ed25519.Verify(f.key.Public().(ed25519.PublicKey), hostoperation.ApplicationRotationRetirementEvidenceSigningBytes(grantEnvelope.Delegation), grantEnvelope.Signature) {
			t.Fatal("grace delegation signature", err)
		}
		rawEvidence, _ := json.Marshal(draft)
		if session.state.retirementCollected == nil || session.state.graceSignedFor != backupHash(rawEvidence) || grant.RetirementEvidenceSHA256 != backupHash(rawEvidence) || grant.RequestSHA256 != draft.RequestSHA256 || grant.HandoverSHA256 != draft.HandoverSHA256 || grant.GraceHours != 24 || grant.RecentUseSeconds != 300 || !grant.AfterInteractiveExpiry || grant.ScheduleBefore != draft.ValidUntil || grant.OldUser != session.state.request.Review.ActiveUser || grant.NewUser != session.state.request.Review.StandbyUser {
			t.Fatal("unbound future delegation or consumed collection")
		}
		if graceFault == "grace-replay" {
			repeated, err := session.SignCollectedGraceDelegation(context.Background(), draft, f.key)
			if err == nil || repeated != nil {
				t.Fatal("grace delegation signed twice")
			}
			return false
		}
	}
	signed, err := session.SignCollectedRetirementEvidence(context.Background(), draft, f.key)
	if err != nil || session.state.retirementCollected != nil {
		t.Fatal("retirement signing", err)
	}
	var envelope hostoperation.ApplicationRotationRetirementEvidenceEnvelope
	if !canonicalGrowthRecord(signed, &envelope) || !ed25519.Verify(f.key.Public().(ed25519.PublicKey), hostoperation.ApplicationRotationRetirementEvidenceSigningBytes(envelope.Evidence), envelope.Signature) || ed25519.Verify(f.key.Public().(ed25519.PublicKey), hostoperation.ApplicationRotationEvidenceSigningBytes(envelope.Evidence), envelope.Signature) {
		t.Fatal("signature domain")
	}
	if _, err := send("retirement-evidence", signed, accept); err != nil || session.state.handover == nil || session.state.recovery == nil {
		t.Fatal("retirement evidence exchange", err)
	}
	if session.state.request.Review.Lifecycle.RetirementMode == "lock-now" {
		admission := session.state.retirementAdmission
		if admission == nil || !admission.accepted || !admission.fresh(session.state, time.Now().UTC()) || admission.matches(session.state, signed, time.Now().UTC()) {
			t.Fatal("immediate evidence acknowledgement missing or reusable")
		}
		signed[0] ^= 1
		if !admission.fresh(session.state, time.Now().UTC()) {
			t.Fatal("returned signature envelope aliases retained admission")
		}
	}
	if session.state.request.Review.Lifecycle.RetirementMode == "after-grace" {
		admission := session.state.graceAdmission
		if admission == nil || !admission.retirementAccepted || admission.accepted {
			t.Fatal("retirement acknowledgement not retained")
		}
		payload := append([]byte(nil), admission.envelope...)
		if !admission.matchesDelegation(session.state, payload, time.Now().UTC()) {
			t.Fatal("retained delegation not current")
		}
		for _, fault := range []string{"evidence-not-admitted", "consumed", "recovery", "request", "handover", "expiry", "payload"} {
			candidate := *admission
			bytes := append([]byte(nil), payload...)
			switch fault {
			case "evidence-not-admitted":
				candidate.retirementAccepted = false
			case "consumed":
				candidate.accepted = true
			case "recovery":
				candidate.recoverySHA256 = strings.Repeat("f", 64)
			case "request":
				candidate.value.RequestSHA256 = strings.Repeat("f", 64)
			case "handover":
				candidate.value.HandoverSHA256 = strings.Repeat("f", 64)
			case "expiry":
				candidate.value.ScheduleBefore = time.Now().UTC()
			case "payload":
				bytes[0] ^= 1
			}
			if candidate.matchesDelegation(session.state, bytes, time.Now().UTC()) {
				t.Fatal("foreign or consumed grant accepted", fault)
			}
		}
		_, err := send("grace-delegation", payload, accept)
		if graceFault == "grace-receipt" {
			if err == nil || admission.accepted || session.state.graceAdmission != nil {
				t.Fatal("invalid admission acknowledgement retained")
			}
			return false
		}
		if err != nil || !admission.accepted {
			t.Fatal("grace admission exchange", err)
		}
		if admission.matchesDelegation(session.state, payload, time.Now().UTC()) {
			t.Fatal("accepted delegation reusable")
		}
	}
	return true
}

func TestApplicationRotationRetirementCollectionRequiresCustody(t *testing.T) {
	var c *ReadClient
	for _, session := range []*ApplicationRotationHost{nil, {}} {
		v, err := c.CollectApplicationRotationRetirementEvidence(context.Background(), session, ApplicationSecretAccessObservation{}, 10)
		if err == nil || v != (hostoperation.ApplicationRotationRetirementEvidence{}) {
			t.Fatal("missing collection custody")
		}
		if raw, err := session.SignCollectedGraceDelegation(context.Background(), v, nil); err == nil || raw != nil {
			t.Fatal("missing grace signing custody")
		}
		if raw, err := session.SignCollectedRetirementEvidence(context.Background(), v, nil); err == nil || raw != nil {
			t.Fatal("missing signing custody")
		}
	}
}
