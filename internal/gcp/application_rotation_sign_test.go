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
				var envelope hostoperation.ApplicationRotationEvidenceEnvelope
				var got hostoperation.ApplicationRotationControllerEvidence
				if calls != 1 || !canonicalGrowthRecord(raw, &envelope) || envelope.Schema != "HostApplicationRotationEvidenceEnvelopeV1" || !canonicalGrowthRecord(envelope.Evidence, &got) || got != draft || !ed25519.Verify(public, hostoperation.ApplicationRotationEvidenceSigningBytes(envelope.Evidence), envelope.Signature) || session.state.collected != nil {
					t.Fatal("wrong attestation or reusable signing input")
				}
				if err := exchange("controller-evidence", raw); err != nil || session.state.recovery != nil {
					t.Fatal("signed evidence transport", err)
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
			if raw != nil || calls != wantCalls || !session.state.closed || session.state.collected != nil || session.state.recovery != nil || strings.Contains(err.Error(), "private signer") {
				t.Fatal("unsafe signing result", calls, err)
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
