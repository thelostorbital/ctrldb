// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func TestApplicationRotationPublishingJournalRejectsAdoptionAndTampering(t *testing.T) {
	for _, fault := range []string{"none", "partial", "unknown", "replaced", "content", "mode", "symlink"} {
		t.Run(fault, func(t *testing.T) {
			path, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0700); err != nil {
				t.Fatal(err)
			}
			directory, err := control.NewStateDirectory(path)
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Lstat(directory.Path())
			if err != nil {
				t.Fatal(err)
			}
			fresh := func() *applicationRotationPublishingJournal {
				return &applicationRotationPublishingJournal{deploymentWriteJournalFiles: &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "application-rotation-op-aaaaaaaaaaaaaaaa-publish", records: map[string]deploymentLockJournalFile{}}}
			}
			j := fresh()
			if j.writeNext("dispatch", struct{}{}) == nil || j.writeNext("intent", struct{}{}) != nil || !j.check() {
				t.Fatal("journal order")
			}
			if fresh().writeNext("intent", struct{}{}) == nil {
				t.Fatal("existing journal adopted")
			}
			switch fault {
			case "partial":
				err = os.WriteFile(j.path("dispatch"), []byte("{"), 0600)
			case "unknown":
				err = os.WriteFile(j.path("foreign"), []byte("{}"), 0600)
			case "replaced", "symlink":
				err = os.Rename(j.path("intent"), j.path("intent")+".saved")
				if err == nil {
					if fault == "symlink" {
						err = os.Symlink(j.path("intent")+".saved", j.path("intent"))
					} else {
						err = os.WriteFile(j.path("intent"), []byte("{}"), 0600)
					}
				}
			case "content":
				err = os.WriteFile(j.path("intent"), []byte("null"), 0600)
			case "mode":
				err = os.Chmod(j.path("intent"), 0644)
			}
			if err != nil {
				t.Fatal(err)
			}
			if j.check() != (fault == "none") || (j.writeNext("dispatch", struct{}{}) == nil) != (fault == "none") {
				t.Fatal("altered journal permitted dispatch")
			}
			if fault == "none" {
				if j.recordOutcome(hostoperation.ApplicationRotationCommandResult{}, false, true, time.Now().UTC()) != nil || len(j.records) != 4 || fresh().writeNext("intent", struct{}{}) == nil {
					t.Fatal("ambiguous result was not durable or allowed retry")
				}
			}
		})
	}
}

func rotationPublishingHostResult(t *testing.T, h *ApplicationHistory, command hostoperation.ApplicationRotationCommand, request hostoperation.ApplicationRotationRequest, preparation hostoperation.ApplicationRotationPreparationResult, fault string) []byte {
	t.Helper()
	marshal := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, slot := range []string{"intent", "dispatch"} {
		path := filepath.Join(h.source.directory.Path(), "application-rotation-"+request.Review.OperationID+"-publish."+slot+".json")
		if raw, err := os.ReadFile(path); err != nil || !json.Valid(raw) {
			t.Error("publication reached peer without durable controller record", slot, err)
			return []byte("null")
		}
	}
	previous := h.receipt.Profiles[0].Secret
	at := time.Now().UTC()
	published := previous
	published.Version = "projects/" + request.Review.Observation.Resources.ProjectNumber + "/secrets/" + strings.Split(request.Review.Secret, "/")[3] + "/versions/2"
	published.AddedAt = at
	published.SHA256 = strings.Repeat("e", 64)
	r := hostoperation.ApplicationRotationPublicationResult{Schema: "HostApplicationRotationPublicationReceiptV1", RequestSHA256: command.RequestSHA256, CredentialProofSHA256: preparation.CredentialResultSHA256, PreviousVersion: previous, PublishedVersion: published, StartedAt: at, RecordedAt: at}
	if fault == "wrong-proof" {
		r.CredentialProofSHA256 = strings.Repeat("d", 64)
	}
	r.IntentSHA256 = backupHash(marshal(struct {
		Schema                string                           `json:"schema"`
		RequestSHA256         string                           `json:"requestSHA256"`
		CredentialProofSHA256 string                           `json:"credentialProofSHA256"`
		PreviousVersion       hostoperation.EscrowVersionWrite `json:"previousVersion"`
		Parent                string                           `json:"parent"`
		PayloadSHA256         string                           `json:"payloadSHA256"`
		StartedAt             time.Time                        `json:"startedAt"`
	}{"HostApplicationRotationPublicationIntentV1", r.RequestSHA256, r.CredentialProofSHA256, r.PreviousVersion, request.Review.Secret, r.PublishedVersion.SHA256, r.StartedAt}))
	r.PublicationSHA256 = backupHash(marshal(struct {
		Schema       string                           `json:"schema"`
		IntentSHA256 string                           `json:"intentSHA256"`
		Version      hostoperation.EscrowVersionWrite `json:"version"`
		RecordedAt   time.Time                        `json:"recordedAt"`
	}{"HostApplicationRotationPublicationResultV1", r.IntentSHA256, r.PublishedVersion, r.RecordedAt}))
	if fault == "invalid-receipt" {
		return []byte("{}")
	}
	return marshal(r)
}

func TestApplicationRotationOwnedPublication(t *testing.T) {
	base := rotationDraftFixture(t)
	for _, fault := range []string{"none", "no-owner", "generic", "expired", "canceled", "invalid-receipt", "wrong-proof", "publish-lost", "drift-after", "preparation-tamper", "unverified-preparation", "publication-drift", "journal-after", "publish-journal-after", "refresh"} {
		t.Run(fault, func(t *testing.T) {
			f := rotationDraftForHistory(t, base.history, base.key, func(r *hostoperation.ApplicationRotationReview) {
				rotationLifecycleReviewFixture(r)
				r.OperationID = "op-" + backupHash([]byte("publish-" + fault))[:16]
			})
			request, approval, owner := rotationSchedulingOwnerFixture(t, f.history, f.request.Review)
			// A recent owner observation may be reused with the same expiry.
			// Start with a shorter valid request so renewal truly extends it.
			if fault == "refresh" {
				request.ValidUntil = request.ValidUntil.Add(-time.Second)
			}
			f.request = request
			f.secret.observedAt = time.Now().UTC()
			f.secret.metadata.observedAt = f.secret.observedAt
			raw, _ := json.Marshal(request)
			f.signed, _ = json.Marshal(hostoperation.ApplicationRotationEnvelope{Schema: "HostApplicationRotationEnvelopeV1", Request: raw, Signature: ed25519.Sign(f.key, hostoperation.ApplicationRotationSigningBytes(raw))})
			var prepared hostoperation.ApplicationRotationPreparationResult
			var published hostoperation.ApplicationRotationPublicationResult
			response := func(command hostoperation.ApplicationRotationCommand, request hostoperation.ApplicationRotationRequest) []byte {
				switch command.Kind {
				case "prepare":
					raw := rotationPreparingHostResult(t, f.history, command, request)
					if !canonicalGrowthRecord(raw, &prepared) {
						t.Error("preparation peer result")
					}
					return raw
				case "publish":
					raw := rotationPublishingHostResult(t, f.history, command, request, prepared, fault)
					if fault != "invalid-receipt" && !canonicalGrowthRecord(raw, &published) {
						t.Error("publication peer result")
					}
					return raw
				case "publication":
					r := rotationPublicationHostReport(t, f.history, request, command.RequestSHA256)
					r.PublicationSHA256, r.PreviousVersion, r.PublishedVersion = published.PublicationSHA256, published.PreviousVersion, published.PublishedVersion
					if fault == "publication-drift" {
						r.PublishedVersion.Etag = `"changed"`
					}
					raw, _ := json.Marshal(r)
					return raw
				}
				return []byte("null")
			}
			session, exchange, collect, peer := retainedRotationPreparingFixture(t, f, func() time.Time { return time.Now().UTC() }, approval, fault, response)
			draft, err := collect()
			if err != nil {
				t.Fatal("collect", err)
			}
			signed, err := session.SignCollectedControllerEvidence(context.Background(), draft, f.key)
			if err != nil {
				t.Fatal("sign", err)
			}
			if err := exchange("controller-evidence", signed); err != nil {
				t.Fatal("accept", err)
			}
			until := draft.ValidUntil
			if session.state.until.Before(until) {
				until = session.state.until
			}
			command, err := session.DraftCommand("prepare", nil, until)
			if err != nil {
				t.Fatal("draft prepare", err)
			}
			returned, err := session.PrepareStandby(context.Background(), owner, approval, signRotationHostCommand(t, f.key, command))
			if err != nil {
				t.Fatal("prepare", err)
			}
			// A caller can edit its receipt without changing the pinned preparation.
			returned.Desired.Users[0].Name = "caller-edited"
			command, err = session.DraftCommand("publish", nil, until)
			if err != nil {
				t.Fatal("draft publish", err)
			}
			signed = signRotationHostCommand(t, f.key, command)
			before := peer.calls.Load()
			if fault == "generic" {
				if _, err := session.Exchange(context.Background(), signed, func(context.Context, hostoperation.ApplicationRotationCommandResult) error { return nil }); err == nil || peer.calls.Load() != before || session.state.rotationPublishing != nil {
					t.Fatal("generic publication dispatched")
				}
				return
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "no-owner" {
				owner = nil
			}
			if fault == "expired" {
				session.state.clock = func() time.Time { return until }
			}
			if fault == "canceled" {
				cancel()
			}
			if fault == "preparation-tamper" {
				if err := os.WriteFile(session.state.rotationPreparing.path("result"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "unverified-preparation" {
				session.state.rotationPreparing.verifiedAt = time.Time{}
			}
			if fault == "drift-after" {
				reads := 0
				session.state.identity = func(context.Context) (string, error) {
					reads++
					if reads == 2 {
						return "foreign", nil
					}
					return f.history.source.number, nil
				}
			}
			receipt, err := session.PublishPrepared(ctx, owner, approval, signed)
			success := fault == "none" || fault == "publication-drift" || fault == "journal-after" || fault == "publish-journal-after" || fault == "refresh"
			if (err == nil) != success {
				t.Fatalf("publication %s: %v", fault, err)
			}
			dispatched := success || fault == "invalid-receipt" || fault == "wrong-proof" || fault == "publish-lost" || fault == "drift-after"
			if dispatched {
				j := session.state.rotationPublishing
				count := 4
				if success {
					count = 5
				}
				if j == nil || !j.check() || len(j.records) != count || peer.calls.Load() != before+1 {
					t.Fatal("missing publication outcome")
				}
			} else if peer.calls.Load() != before || session.state.rotationPublishing != nil {
				t.Fatal("refused publication dispatched or reserved")
			}
			if !success {
				before = peer.calls.Load()
				if _, err := session.PublishPrepared(context.Background(), owner, approval, signed); err == nil || peer.calls.Load() != before {
					t.Fatal("publication replayed")
				}
				return
			}
			j := session.state.rotationPublishing
			historic, err := j.receipt(session.state, until.Add(time.Millisecond))
			if err != nil || historic != receipt {
				t.Fatal("expired write authority erased historical evidence", err)
			}
			saved := bytes.Clone(j.records["result"].data)
			receipt.PublishedVersion.Version = "caller-edited"
			if !bytes.Equal(saved, j.records["result"].data) {
				t.Fatal("returned publication aliases journal")
			}
			if fault == "refresh" {
				renewed, err := owner.SignedApplicationRotationHostRequest(context.Background(), approval, f.key, f.history.grant.SessionKeySHA256())
				if err != nil {
					t.Fatal("renew", err)
				}
				var oldEnvelope, nextEnvelope hostoperation.ApplicationRotationEnvelope
				if !canonicalGrowthRecord(session.state.signed, &oldEnvelope) || !canonicalGrowthRecord(renewed, &nextEnvelope) {
					t.Fatal("refresh envelopes")
				}
				oldParsed, oldErr := hostoperation.ParseApplicationRotationRequest(oldEnvelope.Request, time.Now().UTC())
				nextParsed, nextErr := hostoperation.ParseApplicationRotationRequest(nextEnvelope.Request, time.Now().UTC())
				if oldErr != nil || nextErr != nil || !oldParsed.CanRefresh(nextParsed, time.Now().UTC()) {
					var oldRequest, nextRequest hostoperation.ApplicationRotationRequest
					_ = json.Unmarshal(oldEnvelope.Request, &oldRequest)
					_ = json.Unmarshal(nextEnvelope.Request, &nextRequest)
					t.Fatalf("refresh continuity: old=%v next=%v issued delta=%s expiry delta=%s", oldErr, nextErr, nextRequest.IssuedAt.Sub(oldRequest.IssuedAt), nextRequest.ValidUntil.Sub(oldRequest.ValidUntil))
				}
				beforeRefresh := peer.calls.Load()
				if err := exchange("refresh", renewed); err != nil {
					t.Fatalf("refresh: %v; host calls=%d", err, peer.calls.Load()-beforeRefresh)
				}
				if session.state.rotationAdmission != nil {
					t.Fatal("refresh retained write admission")
				}
			}
			if fault == "journal-after" || fault == "publish-journal-after" {
				path := j.preparing.path("result")
				if fault == "publish-journal-after" {
					path = j.path("result")
				}
				if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
				before = peer.calls.Load()
				if err := exchange("publication", nil); err == nil || peer.calls.Load() != before {
					t.Fatal("tampered write journal allowed read dispatch")
				}
				return
			}
			command, err = session.DraftCommand("publication", nil, session.state.until)
			if err != nil {
				t.Fatal("publication observation draft", err)
			}
			callbacks := 0
			_, err = session.Exchange(context.Background(), signRotationHostCommand(t, f.key, command), func(context.Context, hostoperation.ApplicationRotationCommandResult) error { callbacks++; return nil })
			if fault == "publication-drift" {
				if err == nil || callbacks != 0 {
					t.Fatal("substituted publication reached callback")
				}
				return
			}
			if err != nil || callbacks != 1 || session.state.published == nil {
				t.Fatal("published read continuation", err)
			}
			if _, err := j.receipt(session.state, time.Now().UTC()); err != nil {
				t.Fatal("read cleared pinned write result", err)
			}
			before = peer.calls.Load()
			if _, err := session.PublishPrepared(context.Background(), owner, approval, signed); err == nil || peer.calls.Load() != before {
				t.Fatal("completed publication replayed")
			}
		})
	}
}
