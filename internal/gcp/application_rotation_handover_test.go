// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func TestOriginalApplicationRotationHandoverChecksAcknowledgedPublication(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	dir, op, _, key := applicationHistoryFixture(t)
	h, err := ReadApplicationHistory(dir, op, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "sign-missing-publication", "sign-latest", "sign-old-version", "sign-future", "sign-before-publication", "sign-wrong-key", "sign-cancelled", "sign-expiry", "sign-clock-rollback", "sign-replay", "retire-now", "retire-now-invalid", "retire-now-lost", "retire-now-generic", "retire-now-no-owner", "retire-now-secret-disable", "grace", "grace-receipt", "grace-replay", "grace-cancelled", "grace-schedule", "grace-schedule-secret-disable", "grace-schedule-secret-disable-health-no-completion", "grace-schedule-secret-disable-health-cancel", "grace-schedule-secret-disable-ambiguous", "grace-schedule-secret-disable-canceled", "grace-schedule-secret-disable-readback", "grace-schedule-secret-disable-permission", "grace-schedule-secret-disable-journal", "grace-schedule-invalid", "grace-schedule-lost", "grace-schedule-generic", "grace-schedule-no-owner", "waiting", "callback-expiry", "signature", "publication", "version", "expired-ack", "missing-publication", "report-ack", "report-identity", "report-converged", "report-unknown"} {
		t.Run(fault, func(t *testing.T) {
			converged := fault == "none" || strings.HasPrefix(fault, "grace") || strings.HasPrefix(fault, "retire-now")
			policy := rotationLifecycleReviewFixture
			if strings.HasPrefix(fault, "grace") {
				policy = func(r *hostoperation.ApplicationRotationReview) {
					rotationLifecycleReviewFixture(r)
					r.Lifecycle.RetirementMode = "after-grace"
					r.Lifecycle.GraceHours = 24
					if strings.HasPrefix(fault, "grace-schedule") {
						r.OperationID = "op-" + backupHash([]byte(fault))[:16]
					}
				}
			}
			if strings.HasPrefix(fault, "retire-now") {
				policy = func(r *hostoperation.ApplicationRotationReview) {
					rotationLifecycleReviewFixture(r)
					r.Lifecycle.RetirementMode, r.Lifecycle.GraceHours = "lock-now", 0
					r.OperationID = "op-" + backupHash([]byte(fault))[:16]
				}
			}
			signed := signedApplicationRotationHostFixture(t, h, key, policy)
			var envelope hostoperation.ApplicationRotationEnvelope
			var request hostoperation.ApplicationRotationRequest
			if !canonicalGrowthRecord(signed, &envelope) || !canonicalGrowthRecord(envelope.Request, &request) {
				t.Fatal("request")
			}
			var lifecycle *control.DeploymentApproval
			var schedulingOwner *control.DeploymentOwnership
			if strings.HasPrefix(fault, "grace-schedule") || strings.HasPrefix(fault, "retire-now") {
				var approval control.DeploymentApproval
				request, approval, schedulingOwner = rotationSchedulingOwnerFixture(t, h, request.Review)
				lifecycle = &approval
			} else {
				request.ValidUntil = request.IssuedAt.Add(time.Minute)
			}
			requestRaw, _ := json.Marshal(request)
			envelope.Request = requestRaw
			envelope.Signature = ed25519.Sign(key, hostoperation.ApplicationRotationSigningBytes(requestRaw))
			signed, _ = json.Marshal(envelope)
			var retirementFixture *applicationRotationDraftFixture
			if converged {
				f := rotationDraftForHistory(t, h, key, policy)
				retirementFixture = &f
			}
			var saved hostoperation.ApplicationRotationPublicationObservation
			var admitted hostoperation.ApplicationRotationRestartAcknowledgement
			var schedulingGrant hostoperation.ApplicationGraceDelegation
			var schedulingHandover hostoperation.ApplicationRotationHandoverObservation
			var retirementEvidence hostoperation.ApplicationRotationRetirementEvidence
			conn, access, peer := rotationHostSSHFixture(t, h.grant, key, fault, func(command hostoperation.ApplicationRotationCommand, r hostoperation.ApplicationRotationRequest) []byte {
				switch command.Kind {
				case "retirement-evidence":
					var envelope hostoperation.ApplicationRotationRetirementEvidenceEnvelope
					if !canonicalGrowthRecord(command.Payload, &envelope) || !canonicalGrowthRecord(envelope.Evidence, &retirementEvidence) {
						return []byte("{}")
					}
					return []byte("null")
				case "retire-now":
					return rotationImmediateHostResult(t, h, command, r, retirementEvidence, schedulingHandover, fault == "retire-now-invalid")
				case "schedule-grace":
					return rotationSchedulingHostResult(t, h, command, r, schedulingGrant, schedulingHandover, fault == "grace-schedule-invalid")
				case "grace-delegation":
					var grantEnvelope hostoperation.ApplicationGraceDelegationEnvelope
					if !canonicalGrowthRecord(command.Payload, &grantEnvelope) || !canonicalGrowthRecord(grantEnvelope.Delegation, &schedulingGrant) {
						return []byte("{}")
					}
					if fault == "grace-receipt" {
						return []byte(`{"accepted":true}`)
					}
					return []byte("null")
				case "recovery":
					if retirementFixture == nil {
						return []byte("{}")
					}
					recovery := retirementFixture.recovery
					recovery.RequestSHA256, recovery.OperationID = command.RequestSHA256, r.Review.OperationID
					recovery.ObservedAt = time.Now().UTC()
					recovery.WindowEnd.Window.ObservedAt = recovery.ObservedAt
					recovery.WindowEnd.Window.Backup.ObservedAt = recovery.ObservedAt
					recovery.WindowEnd.Window.ClusterTime.Seconds = uint32(recovery.ObservedAt.Unix())
					recovery.ValidUntil = recovery.ObservedAt.Add(20 * time.Second)
					if r.ValidUntil.Before(recovery.ValidUntil) {
						recovery.ValidUntil = r.ValidUntil
					}
					raw, _ := json.Marshal(recovery)
					return raw
				case "publication":
					saved = rotationPublicationHostReport(t, h, r, command.RequestSHA256)
					raw, _ := json.Marshal(saved)
					return raw
				case "restart-acknowledgement":
					var verifyErr error
					admitted, verifyErr = hostoperation.VerifyApplicationRotationRestartAcknowledgement(key.Public().(ed25519.PublicKey), command.Payload)
					if verifyErr != nil {
						return []byte(`{}`)
					}
					return []byte("null")
				case "handover":
					first := rotationPublicationHostReport(t, h, r, command.RequestSHA256)
					first.PublishedVersion = saved.PublishedVersion
					ackRaw, _ := json.Marshal(admitted)
					report := hostoperation.ApplicationRotationHandoverObservation{Schema: "HostApplicationRotationHandoverObservationV1", Acknowledgement: admitted, AcknowledgementSHA256: backupHash(ackRaw), First: first, ObservedAt: first.Users.ObservedAt, ValidUntil: first.Users.ValidUntil}
					if converged {
						report.First.Users.Pairs[0].ConnectionsB.Idle = 1
						time.Sleep(time.Until(first.Users.ObservedAt.Add(30 * time.Second)))
						second := rotationPublicationHostReport(t, h, r, command.RequestSHA256)
						second.PublishedVersion = saved.PublishedVersion
						second.Users.Pairs[0].ConnectionsB.Idle = 1
						report.Second = &second
						report.Converged = true
						report.ObservedAt = second.Users.ObservedAt
						report.ValidUntil = second.Users.ValidUntil
					}
					switch fault {
					case "report-ack":
						report.Acknowledgement.RestartedAt = report.Acknowledgement.RestartedAt.Add(time.Nanosecond)
					case "report-identity":
						report.First.Users.Pairs[0].B.UserID = strings.Repeat("f", 32)
					case "report-converged":
						report.Converged = true
					}
					schedulingHandover = report
					raw, _ := json.Marshal(report)
					if fault == "report-unknown" {
						raw = append([]byte(`{"unknown":true,`), raw[1:]...)
					}
					return raw
				default:
					return []byte("null")
				}
			})
			reads := growthGuestReads{
				identity: func(context.Context) (string, error) { return h.source.number, nil },
				profile: func(context.Context) (OSLoginIdentity, error) {
					return OSLoginIdentity{account: h.source.inputs.Account, project: h.source.inputs.Project, username: access.User, digest: backupHash([]byte("profile")), observedAt: time.Now().UTC(), validUntil: access.ExpiresAt}, nil
				},
				pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
					return BootstrapHostKeyObservation{target: target, public: access.HostKey.Marshal(), observedAt: time.Now().UTC(), validUntil: access.ExpiresAt}, nil
				},
				connect: func(context.Context) (net.Conn, error) { return conn, nil },
			}
			session, err := openOriginalApplicationRotationMode(context.Background(), h, access, key.Public().(ed25519.PublicKey), signed, func() time.Time { return time.Now().UTC() }, reads, lifecycle)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			bound, err := session.ValidUntil()
			if err != nil {
				t.Fatal(err)
			}
			if request.ValidUntil.Before(bound) {
				bound = request.ValidUntil
			}
			send := func(kind string, payload []byte, validate func(context.Context, hostoperation.ApplicationRotationCommandResult) error) (hostoperation.ApplicationRotationCommandResult, error) {
				command, err := session.DraftCommand(kind, payload, bound)
				if err != nil {
					return hostoperation.ApplicationRotationCommandResult{}, err
				}
				return session.Exchange(context.Background(), signRotationHostCommand(t, key, command), validate)
			}
			accept := func(context.Context, hostoperation.ApplicationRotationCommandResult) error { return nil }
			if _, err := send("begin", nil, accept); err != nil {
				t.Fatal(err)
			}
			if fault == "sign-missing-publication" {
				if raw, err := session.SignManualRestart(context.Background(), "latest", time.Now().UTC(), key); err == nil || raw != nil || peer.calls.Load() != 1 || !session.state.closed {
					t.Fatal("missing publication permitted restart signing")
				}
				return
			}
			if fault == "missing-publication" {
				if _, err := send("restart-acknowledgement", []byte("{}"), accept); err == nil || peer.calls.Load() != 1 {
					t.Fatal("missing publication transmitted")
				}
				return
			}
			if _, err := send("publication", nil, accept); err != nil {
				t.Fatal(err)
			}
			published, err := session.PublishedSecret()
			if err != nil {
				t.Fatal(err)
			}
			var record applicationPublishedSecretRecord
			if !canonicalGrowthRecord(published.JSON(), &record) {
				t.Fatal("publication identity")
			}
			now := time.Now().UTC()
			ack := hostoperation.ApplicationRotationRestartAcknowledgement{Schema: "HostApplicationRotationRestartAcknowledgementV1", RequestSHA256: record.RequestSHA256, PublicationSHA256: record.PublicationSHA256, PublishedVersion: record.PublishedVersion, RestartedAt: now, IssuedAt: now, ValidUntil: now.Add(20 * time.Second)}
			switch fault {
			case "publication":
				ack.PublicationSHA256 = strings.Repeat("f", 64)
			case "version":
				ack.PublishedVersion.Version += "0"
			case "expired-ack":
				ack.ValidUntil = now
			}
			ackRaw, _ := json.Marshal(ack)
			ackEnvelope := hostoperation.ApplicationRotationRestartEnvelope{Schema: "HostApplicationRotationRestartEnvelopeV1", Acknowledgement: ackRaw, Signature: ed25519.Sign(key, hostoperation.ApplicationRotationRestartSigningBytes(ackRaw))}
			if fault == "signature" {
				ackEnvelope.Signature[0] ^= 1
			}
			payload, _ := json.Marshal(ackEnvelope)
			if fault != "signature" && fault != "publication" && fault != "version" && fault != "expired-ack" {
				selected, restarted := record.PublishedVersion.Version, now
				signContext, cancel := context.WithCancel(context.Background())
				defer cancel()
				signCalls := 0
				signer := maintenanceOpaqueSigner{public: key.Public().(ed25519.PublicKey), sign: func(message []byte) ([]byte, error) {
					signCalls++
					switch fault {
					case "sign-cancelled":
						cancel()
					case "sign-expiry":
						session.state.clock = func() time.Time { return request.ValidUntil }
					case "sign-clock-rollback":
						session.state.clock = func() time.Time { return now.Add(-time.Second) }
					}
					return ed25519.Sign(key, message), nil
				}}
				switch fault {
				case "sign-latest":
					selected = selected[:strings.LastIndex(selected, "/")+1] + "latest"
				case "sign-old-version":
					selected = record.PreviousVersion.Version
				case "sign-future":
					restarted = now.Add(time.Hour)
				case "sign-before-publication":
					restarted = record.PublishedVersion.AddedAt.Add(-time.Nanosecond)
				case "sign-wrong-key":
					signer.public = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{77}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
				}
				payload, err = session.SignManualRestart(signContext, selected, restarted, signer)
				if fault == "sign-replay" && err == nil {
					payload, err = session.SignManualRestart(signContext, selected, restarted, signer)
				}
				if strings.HasPrefix(fault, "sign-") {
					expectedSignCalls := 0
					if fault == "sign-cancelled" || fault == "sign-expiry" || fault == "sign-clock-rollback" || fault == "sign-replay" {
						expectedSignCalls = 1
					}
					if signCalls != expectedSignCalls {
						t.Fatal("unexpected signer invocation count", signCalls)
					}
					if err == nil || payload != nil || !session.state.closed || peer.calls.Load() != 2 {
						t.Fatal("invalid restart testimony signed or dispatched")
					}
					return
				}
				if err != nil {
					t.Fatal("manual restart signing", err)
				}
			}
			_, err = send("restart-acknowledgement", payload, accept)
			if fault == "signature" || fault == "publication" || fault == "version" || fault == "expired-ack" {
				if err == nil || peer.calls.Load() != 2 {
					t.Fatal("invalid acknowledgement transmitted")
				}
				return
			}
			if err != nil || session.state.restart == nil || session.state.published != nil {
				t.Fatal("acknowledgement not retained", err)
			}
			callbacks := 0
			result, err := send("handover", nil, func(_ context.Context, r hostoperation.ApplicationRotationCommandResult) error {
				callbacks++
				clear(r.Receipt)
				if fault == "callback-expiry" {
					session.state.clock = func() time.Time { return request.ValidUntil }
				}
				return nil
			})
			if fault == "callback-expiry" {
				if err == nil || callbacks != 1 || session.state.restart != nil {
					t.Fatal("expired callback accepted")
				}
				return
			}
			if !converged && fault != "waiting" {
				if err == nil || callbacks != 0 || session.state.restart != nil {
					t.Fatal("invalid handover exposed")
				}
				return
			}
			var report hostoperation.ApplicationRotationHandoverObservation
			if err != nil || callbacks != 1 || !canonicalGrowthRecord(result.Receipt, &report) || report.Converged != (converged) || (report.Second != nil) != (converged) || session.state.restart != nil {
				t.Fatal("handover exchange", err)
			}
			if report.Second != nil && report.First.Users.ValidUntil.After(report.Second.Users.ObservedAt) {
				t.Fatal("first report not historical")
			}

			if converged {
				retained, err := session.state.retainedHandover(time.Now().UTC())
				if err != nil || !retained.Converged {
					t.Fatal("missing retained handover", err)
				}
				snapshot := bytes.Clone(session.state.handover.data)
				clear(result.Receipt)
				retained.Second.Users.Pairs = nil
				if _, err := session.state.retainedHandover(time.Now().UTC()); err != nil {
					t.Fatal("caller mutated retained handover", err)
				}
				session.state.handover.data[0] ^= 1
				if _, err := session.state.retainedHandover(time.Now().UTC()); err == nil {
					t.Fatal("tampered handover accepted")
				}
				session.state.handover.data = snapshot
				if _, err := session.state.retainedHandover(request.ValidUntil); err == nil {
					t.Fatal("expired request retained authority")
				}
				original := session.state.request
				session.state.request.ValidUntil = original.ValidUntil.Add(-time.Nanosecond)
				if _, err := session.state.retainedHandover(time.Now().UTC()); err == nil {
					t.Fatal("changed request accepted")
				}
				session.state.request = original
				if !checkRotationRetirementEvidence(t, session, published, *retirementFixture, send, fault) {
					if !session.state.closed || session.state.retirementCollected != nil || session.state.handover != nil {
						t.Fatal("grace refusal retained custody")
					}
					return
				}
				if lifecycle != nil {
					if strings.HasPrefix(fault, "retire-now") {
						if !checkRotationImmediateController(t, session, schedulingOwner, *lifecycle, key, peer, fault) {
							return
						}
					} else if !checkRotationSchedulingController(t, session, schedulingOwner, *lifecycle, key, peer, fault) {
						return
					}
				}
			} else if session.state.handover != nil {
				t.Fatal("nonconverged handover retained")
			}
			finish, err := session.DraftCommand("finish", nil, bound)
			if err != nil {
				t.Fatal(err)
			}
			if session.Finish(context.Background(), signRotationHostCommand(t, key, finish)) != nil {
				t.Fatal("finish")
			}
			if session.state.handover != nil {
				t.Fatal("finished session retained handover")
			}
		})
	}
}
