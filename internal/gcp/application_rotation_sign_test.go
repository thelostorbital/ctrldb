// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func retainedRotationSigningFixture(t *testing.T, f applicationRotationDraftFixture, clock func() time.Time) (*ApplicationRotationHost, func(string, []byte) error, func() (hostoperation.ApplicationRotationControllerEvidence, error)) {
	t.Helper()
	h := f.history
	conn, access, _ := rotationHostSSHFixture(t, h.grant, f.key, "", func(command hostoperation.ApplicationRotationCommand, request hostoperation.ApplicationRotationRequest) []byte {
		r := f.recovery
		r.RequestSHA256, r.ObservedAt = command.RequestSHA256, time.Now().UTC()
		r.ValidUntil = r.ObservedAt.Add(20 * time.Second)
		if request.ValidUntil.Before(r.ValidUntil) {
			r.ValidUntil = request.ValidUntil
		}
		raw, _ := json.Marshal(r)
		return raw
	})
	reads := growthGuestReads{
		identity: func(context.Context) (string, error) { return h.source.number, nil },
		profile: func(context.Context) (OSLoginIdentity, error) {
			return OSLoginIdentity{account: h.source.inputs.Account, project: h.source.inputs.Project, username: access.User, digest: backupHash([]byte("profile")), observedAt: clock(), validUntil: access.ExpiresAt}, nil
		},
		pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
			return BootstrapHostKeyObservation{target: target, public: access.HostKey.Marshal(), observedAt: clock(), validUntil: access.ExpiresAt}, nil
		},
		connect: func(context.Context) (net.Conn, error) { return conn, nil },
	}
	session, err := openOriginalApplicationRotation(context.Background(), h, access, f.key.Public().(ed25519.PublicKey), f.signed, clock, reads)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	exchange := func(kind string, payload []byte) error {
		command, err := session.DraftCommand(kind, payload, f.request.ValidUntil)
		if err != nil {
			return err
		}
		_, err = session.Exchange(context.Background(), signRotationHostCommand(t, f.key, command), func(ctx context.Context, result hostoperation.ApplicationRotationCommandResult) error {
			if kind != "recovery" {
				return validateRotationHostFixture(ctx, result)
			}
			var report hostoperation.ApplicationRotationRecoveryObservation
			if !canonicalGrowthRecord(result.Receipt, &report) {
				return errApplicationHistory
			}
			return nil
		})
		return err
	}
	if err := exchange("begin", nil); err != nil {
		t.Fatal(err)
	}
	if err := exchange("recovery", nil); err != nil {
		t.Fatal(err)
	}
	collect := func() (hostoperation.ApplicationRotationControllerEvidence, error) {
		return collectApplicationRotationEvidence(context.Background(), session, f.secret, 10, func(_ context.Context, got *ApplicationHistory, report hostoperation.ApplicationRotationRecoveryObservation, cap int64) (hostoperation.PITRWindowEndByteVerification, error) {
			if got != h || report != *session.state.recovery || cap != 10 {
				t.Fatal("unbound read")
			}
			proof := f.proof
			proof.ObservedAt, proof.VerifiedAt = clock(), clock()
			return proof, nil
		})
	}
	return session, exchange, collect
}

func TestApplicationRotationSignsOnlyCollectedCurrentEvidence(t *testing.T) {
	base := rotationDraftFixture(t)
	for _, fault := range []string{"none", "revalidate", "no-collection", "changed-draft", "superseded", "new-recovery", "refresh", "expired-before", "canceled-before", "foreign-key", "wrong-signature", "wrong-domain", "signer-error", "signer-panic", "expires-during-sign", "clock-rollback", "cancel-during-sign", "close-during-sign", "history-drift"} {
		t.Run(fault, func(t *testing.T) {
			f := rotationDraftForHistory(t, base.history, base.key)
			var override time.Time
			clock := func() time.Time {
				if !override.IsZero() {
					return override
				}
				return time.Now().UTC()
			}
			session, exchange, collect := retainedRotationSigningFixture(t, f, clock)
			var draft hostoperation.ApplicationRotationControllerEvidence
			var err error
			if fault == "no-collection" {
				proof := f.proof
				proof.ObservedAt, proof.VerifiedAt = clock(), clock()
				draft, err = DraftOriginalApplicationRotationEvidence(f.history, f.key.Public().(ed25519.PublicKey), f.signed, *session.state.recovery, f.secret, proof, clock())
			} else {
				draft, err = collect()
			}
			if err != nil || (session.state.collected == nil) != (fault == "no-collection") {
				t.Fatal("collect", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			public := f.key.Public().(ed25519.PublicKey)
			_, other, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "changed-draft":
				draft.SecretAccessSHA256 = strings.Repeat("f", 64)
			case "superseded":
				if _, err := collect(); err != nil {
					t.Fatal(err)
				}
			case "new-recovery":
				if err := exchange("recovery", nil); err != nil {
					t.Fatal(err)
				}
			case "revalidate":
				if err := exchange("revalidate", nil); err != nil {
					t.Fatal(err)
				}
			case "refresh":
				next := f.request
				next.IssuedAt, next.ValidUntil = clock(), next.ValidUntil.Add(time.Second)
				if err := exchange("refresh", signRotationHostRequest(t, f.key, next)); err != nil {
					t.Fatal(err)
				}
			case "expired-before":
				override = draft.ValidUntil
			case "canceled-before":
				cancel()
			case "foreign-key":
				public = other.Public().(ed25519.PublicKey)
			}
			file := "host-admission-" + f.history.source.approval.Scope().OperationID + ".protection.access.verified.json"
			path := filepath.Join(f.history.source.directory.Path(), file)
			if fault == "history-drift" {
				old := bytes.Clone(f.history.source.files[file])
				defer func() {
					if err := os.WriteFile(path, old, 0600); err != nil {
						t.Error(err)
					}
				}()
			}
			calls := 0
			closed := make(chan struct{})
			signer := maintenanceOpaqueSigner{public: public, sign: func(message []byte) ([]byte, error) {
				calls++
				switch fault {
				case "wrong-signature":
					return ed25519.Sign(other, message), nil
				case "wrong-domain":
					return ed25519.Sign(f.key, hostoperation.ApplicationRotationSigningBytes(message)), nil
				case "signer-error":
					return nil, errors.New("private signer diagnostic")
				case "signer-panic":
					panic("private signer diagnostic")
				case "expires-during-sign":
					override = draft.ValidUntil
				case "clock-rollback":
					override = f.now.Add(-time.Second)
				case "cancel-during-sign":
					cancel()
				case "close-during-sign":
					go func() { defer close(closed); copy := *session; _ = copy.Close() }()
					<-session.state.ctx.Done()
				case "history-drift":
					if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return ed25519.Sign(f.key, message), nil
			}}
			raw, err := session.SignCollectedControllerEvidence(ctx, draft, signer)
			if fault == "close-during-sign" {
				select {
				case <-closed:
				case <-time.After(3 * time.Second):
					t.Fatal("close blocked")
				}
			}
			success := fault == "none" || fault == "revalidate"
			if (err == nil) != success {
				t.Fatal("signing decision", fault, err)
			}
			if success {
				admission := session.state.rotationAdmission
				if admission == nil || admission.accepted || !admission.matches(session.state, raw, clock()) {
					t.Fatal("missing pending collected provenance")
				}
				var envelope hostoperation.ApplicationRotationEvidenceEnvelope
				var got hostoperation.ApplicationRotationControllerEvidence
				if calls != 1 || !canonicalGrowthRecord(raw, &envelope) || envelope.Schema != "HostApplicationRotationEvidenceEnvelopeV1" || !canonicalGrowthRecord(envelope.Evidence, &got) || got != draft || !ed25519.Verify(public, hostoperation.ApplicationRotationEvidenceSigningBytes(envelope.Evidence), envelope.Signature) || session.state.collected != nil {
					t.Fatal("wrong attestation or reusable signing input")
				}
				if err := exchange("controller-evidence", raw); err != nil || session.state.recovery != nil {
					t.Fatal("signed evidence transport", err)
				}
				if session.state.rotationAdmission != admission || !admission.accepted || !admission.fresh(session.state, clock()) || admission.fresh(session.state, draft.ValidUntil) {
					t.Fatal("accepted provenance missing or expiry widened")
				}
				if again, err := session.SignCollectedControllerEvidence(ctx, draft, signer); err == nil || again != nil || calls != 1 {
					t.Fatal("replayed evidence reached signer")
				}
				return
			}
			wantCalls := 1
			switch fault {
			case "no-collection", "changed-draft", "superseded", "new-recovery", "refresh", "expired-before", "canceled-before", "foreign-key":
				wantCalls = 0
			}
			if raw != nil || calls != wantCalls || !session.state.closed || session.state.collected != nil || session.state.recovery != nil || session.state.rotationAdmission != nil || strings.Contains(err.Error(), "private signer") {
				t.Fatal("unsafe signing result", calls, err)
			}
		})
	}
}

func TestApplicationRotationCollectedAdmissionLifetime(t *testing.T) {
	base := rotationDraftFixture(t)
	for _, action := range []string{"revalidate", "new-recovery", "refresh", "close", "finish", "different-envelope", "returned-bytes", "foreign-session", "expires-after-host", "canceled-after-host"} {
		t.Run(action, func(t *testing.T) {
			f := rotationDraftForHistory(t, base.history, base.key)
			var override time.Time
			clock := func() time.Time {
				if !override.IsZero() {
					return override
				}
				return time.Now().UTC()
			}
			session, exchange, collect := retainedRotationSigningFixture(t, f, clock)
			draft, err := collect()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := session.SignCollectedControllerEvidence(context.Background(), draft, f.key)
			if err != nil {
				t.Fatal(err)
			}
			a := session.state.rotationAdmission
			if action == "foreign-session" {
				other := &applicationRotationHostState{rotationAdmission: a}
				if a.fresh(other, clock()) || a.matches(other, raw, clock()) {
					t.Fatal("transferred provenance accepted")
				}
				return
			}
			if action == "different-envelope" || action == "returned-bytes" {
				original := bytes.Clone(raw)
				raw[len(raw)-2] ^= 1
				if !bytes.Equal(a.envelope, original) {
					t.Fatal("returned bytes alias retained provenance")
				}
				if action == "different-envelope" {
					reads := 0
					session.state.identity = func(context.Context) (string, error) { reads++; return f.history.source.number, nil }
					if err := exchange("controller-evidence", raw); err == nil || reads != 0 || !session.state.closed || session.state.rotationAdmission != nil {
						t.Fatal("changed envelope dispatched or retained", reads, err)
					}
					return
				}
				raw = original
			}
			if action == "expires-after-host" || action == "canceled-after-host" {
				reads := 0
				session.state.identity = func(context.Context) (string, error) {
					reads++
					if reads == 2 {
						if action == "expires-after-host" {
							override = draft.ValidUntil
						} else {
							session.state.cancel()
						}
					}
					return f.history.source.number, nil
				}
				if err := exchange("controller-evidence", raw); err == nil || reads != 2 || a.accepted || session.state.rotationAdmission != nil || !session.state.closed {
					t.Fatal("interrupted acceptance retained provenance", reads, err)
				}
				return
			}
			if err := exchange("controller-evidence", raw); err != nil || !a.accepted {
				t.Fatal("acceptance", err)
			}
			switch action {
			case "revalidate", "returned-bytes":
				err = exchange("revalidate", nil)
			case "new-recovery":
				err = exchange("recovery", nil)
			case "refresh":
				next := f.request
				next.IssuedAt, next.ValidUntil = clock(), next.ValidUntil.Add(time.Second)
				err = exchange("refresh", signRotationHostRequest(t, f.key, next))
			case "close":
				err = session.Close()
			case "finish":
				command, draftErr := session.DraftCommand("finish", nil, f.request.ValidUntil)
				if draftErr != nil {
					t.Fatal(draftErr)
				}
				err = session.Finish(context.Background(), signRotationHostCommand(t, f.key, command))
			}
			if err != nil {
				t.Fatal(err)
			}
			retained := action == "revalidate" || action == "returned-bytes"
			if (session.state.rotationAdmission == a) != retained || a.fresh(session.state, clock()) != retained {
				t.Fatal("incorrect provenance lifetime")
			}
		})
	}
}

func TestApplicationRotationEvidenceSignerRequiresRetainedSession(t *testing.T) {
	for _, session := range []*ApplicationRotationHost{nil, {}} {
		if raw, err := session.SignCollectedControllerEvidence(context.Background(), hostoperation.ApplicationRotationControllerEvidence{}, nil); err == nil || raw != nil {
			t.Fatal("missing session signed")
		}
	}
}
