// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"golang.org/x/crypto/ssh"
)

func signedOriginalMaintenanceFixture(t *testing.T, h *originalVMMaintenanceHistory, key ed25519.PrivateKey) ([]byte, string) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	review, err := json.Marshal(h.review)
	if err != nil {
		t.Fatal(err)
	}
	acquired := now.Add(-time.Second)
	lease, approved := acquired.Add(5*time.Minute), h.review.ValidUntil
	approval := strings.Repeat("d", 64)
	_, heldRaw, err := control.SealLockRecordV2(control.LockRecordV2{
		Schema: control.LockRecordSchemaV2, Project: h.review.Project, Environment: h.review.Environment, State: control.LockStateHeld,
		WorkflowID: domain.VMMaintenanceWorkflowID, OperationID: h.review.OperationID, PlanID: "plan-" + h.digest[:16],
		PlanV1Hash: strings.Repeat("a", 64), PlanDocumentSHA256: h.digest, ContractHash: strings.Repeat("c", 64),
		EnvelopeSHA256: approval, EnvelopeBindingSHA256: strings.Repeat("e", 64), AcquisitionID: strings.Repeat("1", 32),
		Holder:     &control.BootstrapHolderV1{Account: h.review.Account, WorkstationID: "ws-" + strings.Repeat("2", 32), Hostname: "example-workstation", PID: 123, SessionID: strings.Repeat("3", 32)},
		AcquiredAt: &acquired, HeartbeatAt: &acquired, LeaseUntil: &lease, AuthorizationValidUntil: &approved,
		ExcludesHostAutomations: true, Readers: []string{}, Client: &control.LockClientV1{Schema: control.LockClientSchemaV1, HeartbeatSequence: 1}, CLIVersion: "v0.0.0-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	held, err := hostlock.ParseHeld(heldRaw, h.review.Project, h.review.Environment, now)
	if err != nil {
		t.Fatal(err)
	}
	request := hostoperation.MaintenanceRequest{Schema: "HostVMMaintenanceRequestV1", Review: review, ApprovalSHA256: approval, AcquisitionSHA256: held.AcquisitionSHA256(), Lock: heldRaw, LockGeneration: "999", IssuedAt: now, ValidUntil: now.Add(40 * time.Second)}
	requestRaw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := hostoperation.ParseMaintenanceRequest(requestRaw, now)
	if err != nil {
		t.Fatal(err)
	}
	envelope := hostoperation.MaintenanceEnvelope{Schema: "HostVMMaintenanceEnvelopeV1", Request: requestRaw, Signature: ed25519.Sign(key, hostoperation.MaintenanceSigningBytes(requestRaw))}
	signed, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return signed, parsed.SHA256()
}

func maintenanceSignedSSH(t *testing.T, hostKey ssh.Signer, h *originalVMMaintenanceHistory, signed []byte, requestSHA string) net.Conn {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	clientSide, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	serverSide, err := listener.Accept()
	if err != nil {
		_ = clientSide.Close()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	t.Cleanup(func() {
		_ = clientSide.Close()
		_ = serverSide.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(time.Second):
			t.Error("maintenance SSH server stalled")
		}
	})
	go func() {
		raw := serverSide
		defer func() { _ = raw.Close() }()
		cfg := &ssh.ServerConfig{NoClientAuth: true}
		cfg.AddHostKey(hostKey)
		server, channels, requests, err := ssh.NewServerConn(raw, cfg)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = server.Close() }()
		go ssh.DiscardRequests(requests)
		incoming, ok := <-channels
		if !ok {
			done <- errVMMaintenanceSignedHost
			return
		}
		channel, reqs, err := incoming.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = channel.Close() }()
		exec, ok := <-reqs
		var command struct{ Command string }
		if !ok || exec.Type != "exec" || ssh.Unmarshal(exec.Payload, &command) != nil || !strings.Contains(command.Command, " && /usr/bin/sudo -n -- ") || !strings.Contains(command.Command, " inspect-maintenance-admission --stack ") {
			done <- errVMMaintenanceSignedHost
			return
		}
		_ = exec.Reply(true, nil)
		input, err := io.ReadAll(io.LimitReader(channel, int64(hostoperation.MaxMaintenanceEnvelopeBytes+1)))
		if err != nil || (signed != nil && !bytes.Equal(input, signed)) {
			done <- errVMMaintenanceSignedHost
			return
		}
		if requestSHA == "" {
			var envelope hostoperation.MaintenanceEnvelope
			if json.Unmarshal(input, &envelope) != nil {
				done <- errVMMaintenanceSignedHost
				return
			}
			requestSHA = backupHash(envelope.Request)
		}
		now := time.Now().UTC()
		cfgBoot := h.basis.boot.grant.Configuration()
		report := hostoperation.MaintenanceAdmissionObservation{Schema: "HostVMMaintenanceAdmissionObservationV1", RequestSHA256: requestSHA, AuthorizationSHA256: h.basis.boot.grant.SHA256(), Control: cfgBoot.Control, Resources: cfgBoot.Resources, LockGeneration: "999", ObservedAt: now, ValidUntil: now.Add(15 * time.Second)}
		body, err := json.Marshal(report)
		if err == nil {
			_, err = channel.Write(append(body, '\n'))
		}
		if err == nil {
			_, err = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
		}
		done <- err
	}()
	return clientSide
}

func TestOriginalMaintenanceSignedHostUsesFreshIdentityAndPinnedSSH(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	b, review, _, controllerKey := originalMaintenanceFixtureWithKey(t)
	h, err := readOriginalVMMaintenanceHistory(b.source.directory, growthSourceJSON(t, review), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	signed, requestSHA := signedOriginalMaintenanceFixture(t, h, controllerKey)
	_, hostPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, loginPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(hostPrivate)
	if err != nil {
		t.Fatal(err)
	}
	login, err := ssh.NewSignerFromKey(loginPrivate)
	if err != nil {
		t.Fatal(err)
	}
	cfg := b.boot.grant.Configuration()
	target := hosttransport.ControlReadTarget{Control: cfg.Control, InstanceID: cfg.Resources.InstanceID, Instance: cfg.Resources.InstanceName, Zone: cfg.Resources.Zone, ServiceAccount: cfg.Resources.ServiceAccount}
	access := hosttransport.Request{User: "operator", Stack: cfg.StackDirectory, ReleaseSHA256: cfg.BundleSHA256, SessionKeySHA256: b.boot.grant.SessionKeySHA256(), HostKey: host.PublicKey(), Signer: login, ExpiresAt: time.Now().UTC().Add(50 * time.Second).Truncate(time.Second), ControlRead: &target}
	reads := func() growthGuestReads {
		return growthGuestReads{
			identity: func(context.Context) (string, error) { return b.source.number, nil },
			profile: func(context.Context) (OSLoginIdentity, error) {
				at := time.Now().UTC()
				return OSLoginIdentity{account: b.source.inputs.Account, project: b.source.inputs.Project, username: access.User, digest: backupHash([]byte("profile")), observedAt: at, validUntil: access.ExpiresAt}, nil
			},
			pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
				at := time.Now().UTC()
				return BootstrapHostKeyObservation{target: target, public: host.PublicKey().Marshal(), observedAt: at, validUntil: access.ExpiresAt}, nil
			},
			connect: func(context.Context) (net.Conn, error) {
				return maintenanceSignedSSH(t, host, h, signed, requestSHA), nil
			},
		}
	}
	result, err := observeOriginalVMMaintenanceSignedHost(context.Background(), h, access, controllerKey.Public().(ed25519.PublicKey), signed, func() time.Time { return time.Now().UTC() }, reads())
	if err != nil || !result.Matches(b.boot.grant, requestSHA, time.Now().UTC()) {
		t.Fatal("original signed host admission refused", err)
	}
	mutated := bytes.Clone(signed)
	mutated[len(mutated)-3] ^= 1
	called := false
	noReads := reads()
	noReads.identity = func(context.Context) (string, error) { called = true; return b.source.number, nil }
	if _, err := observeOriginalVMMaintenanceSignedHost(context.Background(), h, access, controllerKey.Public().(ed25519.PublicKey), mutated, func() time.Time { return time.Now().UTC() }, noReads); err == nil || called {
		t.Fatal("tampered request reached provider")
	}
	for _, fault := range []string{"foreign project", "wrong login profile", "wrong host pin"} {
		t.Run(fault, func(t *testing.T) {
			candidate := reads()
			connected := false
			candidate.connect = func(context.Context) (net.Conn, error) { connected = true; return nil, errVMMaintenanceSignedHost }
			switch fault {
			case "foreign project":
				candidate.identity = func(context.Context) (string, error) { return "999", nil }
			case "wrong login profile":
				candidate.profile = func(context.Context) (OSLoginIdentity, error) { return OSLoginIdentity{}, nil }
			case "wrong host pin":
				candidate.pin = func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
					at := time.Now().UTC()
					return BootstrapHostKeyObservation{target: target, public: login.PublicKey().Marshal(), observedAt: at, validUntil: access.ExpiresAt}, nil
				}
			}
			if _, err := observeOriginalVMMaintenanceSignedHost(context.Background(), h, access, controllerKey.Public().(ed25519.PublicKey), signed, func() time.Time { return time.Now().UTC() }, candidate); err == nil || connected {
				t.Fatal("untrusted guest reached SSH", err)
			}
		})
	}
}

func TestOwnedOriginalMaintenanceInspectionKeepsOneOwnerThroughProviderAndHost(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	b, review, _, controllerKey := originalMaintenanceFixtureWithKey(t)
	now := time.Now().UTC()
	reviewRaw := growthSourceJSON(t, review)
	h, err := readOriginalVMMaintenanceHistory(b.source.directory, reviewRaw, now)
	if err != nil {
		t.Fatal(err)
	}
	approval, err := control.PrepareVMMaintenanceApproval(reviewRaw, review.OperationID, review.Account, h.digest, review.Environment, now)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return time.Now().UTC() }
	store, err := control.NewEnvironmentLockStore(control.NewMemoryControlStoreWithClock(clock), review.Environment)
	if err != nil {
		t.Fatal(err)
	}
	holder := control.BootstrapHolderV1{Account: review.Account, WorkstationID: "ws-" + strings.Repeat("4", 32), Hostname: "maintenance-operator", PID: 4242, SessionID: strings.Repeat("5", 32)}
	manager, err := control.AcquireApprovedDeploymentOwnership(control.DeploymentAcquisitionOptions{Context: context.Background(), Approval: approval, Holder: holder, Directory: b.source.directory, Store: store, Revalidator: &resizeAdmissionFixture{now: now}, CLIVersion: "v0.0.0-test", Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = manager.Stop(context.Background()) }()
	owner, err := control.BindDeploymentOwnership(context.Background(), manager, approval.Scope())
	if err != nil {
		t.Fatal(err)
	}
	_, hostPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, loginPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(hostPrivate)
	if err != nil {
		t.Fatal(err)
	}
	login, err := ssh.NewSignerFromKey(loginPrivate)
	if err != nil {
		t.Fatal(err)
	}
	cfg := b.boot.grant.Configuration()
	target := hosttransport.ControlReadTarget{Control: cfg.Control, InstanceID: cfg.Resources.InstanceID, Instance: cfg.Resources.InstanceName, Zone: cfg.Resources.Zone, ServiceAccount: cfg.Resources.ServiceAccount}
	access := hosttransport.Request{User: "operator", Stack: cfg.StackDirectory, ReleaseSHA256: cfg.BundleSHA256, SessionKeySHA256: b.boot.grant.SessionKeySHA256(), HostKey: host.PublicKey(), Signer: login, ExpiresAt: time.Now().UTC().Add(50 * time.Second).Truncate(time.Second), ControlRead: &target}
	admissionCalls, hostCalls := 0, 0
	var signedConn net.Conn
	reads := maintenanceOwnedReads{
		admission: func(context.Context) ([]byte, error) {
			admissionCalls++
			return json.Marshal(struct {
				Schema, ApprovalSHA256, ReviewSHA256, ServiceEvidenceSHA256 string
				ValidUntil                                                  time.Time
			}{"OriginalVMMaintenanceAdmissionV1", approval.Scope().EnvelopeSHA256, h.digest, h.review.ServiceEvidenceSHA256, time.Now().UTC().Add(30 * time.Second)})
		},
		host: func(ctx context.Context, public ed25519.PublicKey, signed []byte) (hosttransport.MaintenanceAdmissionInspection, error) {
			hostCalls++
			return observeOriginalVMMaintenanceSignedHost(ctx, h, access, public, signed, clock, growthGuestReads{
				identity: func(context.Context) (string, error) { return b.source.number, nil },
				profile: func(context.Context) (OSLoginIdentity, error) {
					at := time.Now().UTC()
					return OSLoginIdentity{account: review.Account, project: review.Project, username: access.User, digest: backupHash([]byte("profile")), observedAt: at, validUntil: access.ExpiresAt}, nil
				},
				pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
					at := time.Now().UTC()
					return BootstrapHostKeyObservation{target: target, public: host.PublicKey().Marshal(), observedAt: at, validUntil: access.ExpiresAt}, nil
				},
				connect: func(context.Context) (net.Conn, error) { return signedConn, nil },
			})
		},
	}
	if raw, err := observeOwnedOriginalVMMaintenanceHost(context.Background(), h, approval, nil, controllerKey, issuedMaintenanceHostCredential(access), clock, reads); err == nil || raw != nil || admissionCalls != 0 {
		t.Fatal("missing owner reached provider")
	}
	wrong := append(ed25519.PrivateKey(nil), controllerKey...)
	wrong[ed25519.SeedSize] ^= 1
	if raw, err := observeOwnedOriginalVMMaintenanceHost(context.Background(), h, approval, owner, wrong, issuedMaintenanceHostCredential(access), clock, reads); err == nil || raw != nil || admissionCalls != 0 {
		t.Fatal("invalid controller key reached provider")
	}
	signedConn = maintenanceSignedSSH(t, host, h, nil, "")
	opaque := maintenanceOpaqueSigner{public: controllerKey.Public().(ed25519.PublicKey), sign: func(message []byte) ([]byte, error) { return ed25519.Sign(controllerKey, message), nil }}
	receipt, err := observeOwnedOriginalVMMaintenanceHost(context.Background(), h, approval, owner, opaque, issuedMaintenanceHostCredential(access), clock, reads)
	if err != nil || admissionCalls != 1 || hostCalls != 1 {
		t.Fatal("owner did not span provider and host", err, admissionCalls, hostCalls)
	}
	var result struct {
		Schema, ApprovalSHA256, ReviewSHA256, ProviderAdmissionSHA256, HostRequestSHA256, HostAdmissionSHA256, OwnerEvidenceSHA256 string
		ValidUntil                                                                                                                 time.Time
	}
	if json.Unmarshal(receipt, &result) != nil || result.Schema != "OriginalVMMaintenanceOwnedInspectionV1" || result.ApprovalSHA256 != approval.Scope().EnvelopeSHA256 || result.ReviewSHA256 != h.digest || result.ProviderAdmissionSHA256 == "" || result.HostRequestSHA256 == "" || result.HostAdmissionSHA256 == "" || result.OwnerEvidenceSHA256 == "" || !time.Now().UTC().Before(result.ValidUntil) {
		t.Fatal("owned read-only receipt incomplete")
	}
	priorHostCalls := hostCalls
	reads.admission = func(context.Context) ([]byte, error) {
		return json.Marshal(struct {
			Schema, ApprovalSHA256, ReviewSHA256, ServiceEvidenceSHA256 string
			ValidUntil                                                  time.Time
		}{"OriginalVMMaintenanceAdmissionV1", approval.Scope().EnvelopeSHA256, h.digest, h.review.ServiceEvidenceSHA256, time.Now().UTC().Add(-time.Second)})
	}
	if raw, err := observeOwnedOriginalVMMaintenanceHost(context.Background(), h, approval, owner, controllerKey, issuedMaintenanceHostCredential(access), clock, reads); err == nil || raw != nil || hostCalls != priorHostCalls {
		t.Fatal("expired provider admission reached host")
	}
}

// This test signer exposes only a public key and a signing operation.
type maintenanceOpaqueSigner struct {
	public ed25519.PublicKey
	sign   func([]byte) ([]byte, error)
}

func (s maintenanceOpaqueSigner) Public() crypto.PublicKey {
	return append(ed25519.PublicKey(nil), s.public...)
}
func (s maintenanceOpaqueSigner) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.Hash(0) {
		return nil, errors.New("unexpected signing options")
	}
	return s.sign(message)
}
