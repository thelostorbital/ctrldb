// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func TestApplicationRotationPreparingJournalRejectsAdoptionAndTampering(t *testing.T) {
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
			fresh := func() *applicationRotationPreparingJournal {
				return &applicationRotationPreparingJournal{deploymentWriteJournalFiles: &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "application-rotation-op-aaaaaaaaaaaaaaaa-prepare", records: map[string]deploymentLockJournalFile{}}}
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

func retainedRotationPreparingFixture(t *testing.T, f applicationRotationDraftFixture, clock func() time.Time, approval control.DeploymentApproval, fault string, responses ...func(hostoperation.ApplicationRotationCommand, hostoperation.ApplicationRotationRequest) []byte) (*ApplicationRotationHost, func(string, []byte) error, func() (hostoperation.ApplicationRotationControllerEvidence, error), *rotationHostSSHPeer) {
	t.Helper()
	h := f.history
	peerFault := ""
	if fault == "lost-response" {
		peerFault = "prepare-lost"
	}
	if fault == "publish-lost" {
		peerFault = "publish-lost"
	}
	conn, access, peer := rotationHostSSHFixture(t, h.grant, f.key, peerFault, func(command hostoperation.ApplicationRotationCommand, request hostoperation.ApplicationRotationRequest) []byte {
		if command.Kind != "recovery" && len(responses) == 1 {
			return responses[0](command, request)
		}
		if command.Kind == "prepare" {
			if fault == "invalid-receipt" {
				return []byte("{}")
			}
			return rotationPreparingHostResult(t, h, command, request)
		}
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
	session, err := openOriginalApplicationRotationMode(context.Background(), h, access, f.key.Public().(ed25519.PublicKey), f.signed, clock, reads, &approval)
	if err != nil {
		t.Fatal("open preparation session", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	exchange := func(kind string, payload []byte) error {
		command, err := session.DraftCommand(kind, payload, session.state.until)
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
		t.Fatal("begin", err)
	}
	if err := exchange("recovery", nil); err != nil {
		t.Fatal("recovery", err)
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
	return session, exchange, collect, peer
}

func rotationPreparingHostResult(t *testing.T, h *ApplicationHistory, command hostoperation.ApplicationRotationCommand, request hostoperation.ApplicationRotationRequest) []byte {
	t.Helper()
	marshal := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	access, err := host.RenderProvisionedAccess(h.configuration)
	if err != nil {
		t.Fatal(err)
	}
	d := hostmongo.ApplicationRotationPreparation{OperationID: request.Review.OperationID}
	for i, p := range access.Profiles() {
		original := h.receipt.Profiles[i]
		a := hostmongo.ApplicationUser{Name: p.User, Role: p.Role, Databases: p.Databases, OperationID: original.Identity.OperationID}
		b := hostmongo.ApplicationUser{Name: p.StandbyUser, Role: p.Role, Databases: p.Databases, OperationID: original.Standby.OperationID}
		d.Users = append(d.Users, a, b)
		if p.Name == request.Review.Profile {
			pair := request.Review.Observation.Pairs[i]
			d.Active, d.Standby, d.ActiveBefore, d.StandbyBefore = a, b, pair.A, pair.B
			if request.Review.ActiveUser == b.Name {
				d.Active, d.Standby, d.ActiveBefore, d.StandbyBefore = b, a, pair.B, pair.A
			}
		}
	}
	at := time.Now().UTC()
	d.ActiveBefore.ObservedAt, d.StandbyBefore.ObservedAt = at, at
	c := h.grant.Configuration()
	i := hostmongo.ApplicationRotationPrepareIntent{OperationID: request.Review.OperationID, ConfigurationSHA256: backupHash(marshal(d)), CredentialSHA256: strings.Repeat("f", 64), ReplicaSet: c.ReplicaSet, MemberDNS: c.MemberDNS, Active: d.ActiveBefore, Standby: d.StandbyBefore, StartedAt: at, AdministrativeBoundary: hostmongo.ApplicationAdministrativeBoundary{Schema: "HostApplicationAdministrativeBoundaryV1", OperationID: request.Review.ApplyOperationID, ReplicaSet: c.ReplicaSet, Node: c.MemberDNS, InventorySHA256: strings.Repeat("a", 64), ObservedAt: at, ValidUntil: at.Add(30 * time.Second)}}
	r := hostoperation.ApplicationRotationPreparationResult{Schema: "HostApplicationRotationPreparationResultV1", RequestSHA256: command.RequestSHA256, Desired: d, Prepared: hostmongo.ApplicationRotationPrepared{Intent: i, Standby: i.Standby}, Proof: hostmongo.ApplicationAccessProof{User: d.Standby.Name, Address: c.PrivateAddress, Database: d.Standby.Databases[0], Authenticated: true, WriteReadVerified: d.Standby.Role == "readWrite", AdminReadRefused: true, WrongPasswordRefused: true, ObservedAt: at}, IntentSHA256: strings.Repeat("c", 64), IntentRecordedAt: at, PreparedRecordedAt: at, CredentialIntentRecordedAt: at, RecordedAt: at}
	r.Prepared.Standby.State = "active"
	r.Prepared.Standby.DocumentSHA256 = strings.Repeat("b", 64)
	r.PreparedSHA256 = backupHash(marshal(struct {
		Schema       string                                `json:"schema"`
		IntentSHA256 string                                `json:"intentSHA256"`
		Prepared     hostmongo.ApplicationRotationPrepared `json:"prepared"`
		RecordedAt   time.Time                             `json:"recordedAt"`
	}{"HostApplicationRotationPreparedV1", r.IntentSHA256, r.Prepared, at}))
	r.CredentialIntentSHA256 = backupHash(marshal(struct {
		Schema           string    `json:"schema"`
		PreparedSHA256   string    `json:"preparedSHA256"`
		User             string    `json:"user"`
		Address          string    `json:"address"`
		CredentialSHA256 string    `json:"credentialSHA256"`
		RecordedAt       time.Time `json:"recordedAt"`
	}{"HostApplicationRotationCredentialIntentV1", r.PreparedSHA256, d.Standby.Name, c.PrivateAddress, i.CredentialSHA256, at}))
	r.CredentialResultSHA256 = backupHash(marshal(struct {
		Schema       string                           `json:"schema"`
		IntentSHA256 string                           `json:"intentSHA256"`
		Proof        hostmongo.ApplicationAccessProof `json:"proof"`
		RecordedAt   time.Time                        `json:"recordedAt"`
	}{"HostApplicationRotationCredentialResultV1", r.CredentialIntentSHA256, r.Proof, at}))
	return marshal(r)
}

func TestApplicationRotationOwnedPreparation(t *testing.T) {
	base := rotationDraftFixture(t)
	for _, fault := range []string{"none", "invalid-receipt", "no-owner", "no-admission", "generic", "expired", "canceled", "drift-after", "lost-response"} {
		t.Run(fault, func(t *testing.T) {
			f := rotationDraftForHistory(t, base.history, base.key, func(r *hostoperation.ApplicationRotationReview) {
				rotationLifecycleReviewFixture(r)
				r.OperationID = "op-" + backupHash([]byte("prepare-" + fault))[:16]
			})
			request, approval, owner := rotationSchedulingOwnerFixture(t, f.history, f.request.Review)
			f.request = request
			f.secret.observedAt = time.Now().UTC()
			f.secret.metadata.observedAt = f.secret.observedAt
			raw, _ := json.Marshal(request)
			f.signed, _ = json.Marshal(hostoperation.ApplicationRotationEnvelope{Schema: "HostApplicationRotationEnvelopeV1", Request: raw, Signature: ed25519.Sign(f.key, hostoperation.ApplicationRotationSigningBytes(raw))})
			clock := func() time.Time { return time.Now().UTC() }
			session, exchange, collect, peer := retainedRotationPreparingFixture(t, f, clock, approval, fault)
			draft, err := collect()
			if err != nil {
				t.Fatal(err)
			}
			signed, err := session.SignCollectedControllerEvidence(context.Background(), draft, f.key)
			if err != nil {
				t.Fatal(err)
			}
			if fault == "no-admission" {
				session.state.rotationAdmission = nil
			}
			if err := exchange("controller-evidence", signed); err != nil {
				t.Fatal(err)
			}
			until := draft.ValidUntil
			if session.state.until.Before(until) {
				until = session.state.until
			}
			command, err := session.DraftCommand("prepare", nil, until)
			if err != nil {
				t.Fatal(err)
			}
			signed = signRotationHostCommand(t, f.key, command)
			before := peer.calls.Load()
			if fault == "generic" {
				if _, err := session.Exchange(context.Background(), signed, func(context.Context, hostoperation.ApplicationRotationCommandResult) error { return nil }); err == nil || peer.calls.Load() != before {
					t.Fatal("generic preparation dispatched")
				}
				return
			}
			if fault == "no-owner" {
				owner = nil
			}
			if fault == "expired" {
				session.state.clock = func() time.Time { return until }
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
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
			receipt, err := session.PrepareStandby(ctx, owner, approval, signed)
			if (err == nil) != (fault == "none") {
				t.Fatalf("prepare %s: %v", fault, err)
			}
			if fault == "none" || fault == "invalid-receipt" || fault == "drift-after" || fault == "lost-response" {
				j := session.state.rotationPreparing
				expected := 5
				if fault != "none" {
					expected = 4
				}
				if j == nil || !j.check() || len(j.records) != expected || peer.calls.Load() != before+1 {
					t.Fatal("missing durable prepare outcome")
				}
				if fault == "none" && receipt.Schema != "HostApplicationRotationPreparationResultV1" {
					t.Fatal("missing receipt")
				}
			} else if peer.calls.Load() != before {
				t.Fatal("rejected preparation dispatched")
			}
			before = peer.calls.Load()
			if _, err := session.PrepareStandby(context.Background(), owner, approval, signed); err == nil || peer.calls.Load() != before {
				t.Fatal("preparation replayed")
			}
		})
	}
}
