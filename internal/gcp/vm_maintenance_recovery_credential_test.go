// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestRecoveryCredentialRequiresContinuousPhaseCustody(t *testing.T) {
	base := newMaintenanceSessionFixture(t, "restart")
	_ = base.manager.Stop(context.Background())
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	for index, fault := range []string{"none", "short certificate", "phase failed before", "foreign owner", "phase lost during compute", "journal drift before sign", "parent canceled before sign", "owner lost before sign", "journal drift after sign", "parent canceled during sign", "ambiguous", "expired after sign", "duplicate preparation", "missing client"} {
		t.Run(fault, func(t *testing.T) {
			f := base.forOperation(t, fmt.Sprintf("op-%016x", 2100+index))
			checked := false
			var problem string
			_, err := duringStoppedPowerFixture(t, context.Background(), f, true, func(s *maintenanceControllerSession) error {
				ctx, cancel := context.WithCancel(s.ctx)
				defer cancel()
				s.ctx = ctx
				for i, action := range []string{"stop", "start"} {
					id := []string{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"}[i]
					if err := s.changePower(action, id, s.providerBoundary.ValidUntil, maintenanceResumePowerIO(f)); err != nil {
						problem = "power fixture"
						return err
					}
				}
				phase, err := s.beginRecoveryPhase(f.owner)
				if err != nil {
					problem = "phase fixture"
					return err
				}
				initial, err := prepareVMMaintenanceCredentialJournal(f.h.basis.source.directory, f.h, f.approval, f.clock(), f.clock().Add(4*time.Minute))
				if err != nil {
					problem = "initial credential namespace"
					return err
				}
				if fault == "missing client" {
					credential, err := phase.issueCredential(nil)
					checked = err != nil && credential.access.Signer == nil && s.failed && phase.credentialPrepared && phase.credential != nil && len(phase.credential.records["dispatch"].data) == 0
					return errVMMaintenanceSession
				}
				j, err := phase.prepareCredential()
				if err != nil || j == nil {
					problem = "recovery credential preparation"
					return errVMMaintenanceSession
				}
				if initial.prefix == j.prefix || !initial.unchanged() || !bytes.Contains(j.records["intent"].data, []byte(phase.digest)) {
					problem = "credential namespaces or parent binding"
					return errVMMaintenanceSession
				}
				if fault == "duplicate preparation" {
					_, err := phase.prepareCredential()
					checked = err != nil && s.failed
					return errVMMaintenanceSession
				}
				now := f.clock()
				at := now
				h, a, b := f.h, f.approval, f.h.basis
				until := j.until
				calls := 0
				parentCancellationObserved := false
				var certificate []byte
				tamper := func() error { return os.WriteFile(s.journal.path("provider-start-outcome"), []byte(`{}`), 0600) }
				actions := maintenanceCredentialCalls{
					compute: func(context.Context) (originalVMMaintenanceCompute, error) {
						if fault == "phase lost during compute" {
							s.failed = true
						}
						return originalVMMaintenanceCompute{historyDigest: h.digest, instanceSHA: strings.Repeat("a", 64), capacity: HostDiskCapacityBinding{HostDiskBinding{b.source.host, now, until}, b.source.boot, b.source.data}, observedAt: now, validUntil: until}, nil
					},
					recovery: func(context.Context) (originalVMMaintenanceRecovery, error) {
						return originalVMMaintenanceRecovery{historyDigest: h.digest, sourceSHA: b.sourceSHA, recoverySHA: b.recovery.digest, routeSHA: strings.Repeat("a", 64), protectionSHA: strings.Repeat("b", 64), observedAt: now, validUntil: until}, nil
					},
					login: func(context.Context) (originalVMMaintenanceLoginAdmission, error) {
						return originalVMMaintenanceLoginAdmission{document: []byte(`{"schema":"SyntheticLoginAdmission"}`), reviewSHA: h.digest, approvalSHA: a.Scope().EnvelopeSHA256, sourceSHA: b.sourceSHA, observedAt: now, validUntil: until}, nil
					},
					profile: func(context.Context) (OSLoginIdentity, error) {
						return OSLoginIdentity{account: b.source.inputs.Account, project: b.source.inputs.Project, username: "operator", digest: strings.Repeat("a", 64), observedAt: now, validUntil: until}, nil
					},
					pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
						switch fault {
						case "journal drift before sign":
							if err := tamper(); err != nil {
								return BootstrapHostKeyObservation{}, err
							}
						case "parent canceled before sign":
							cancel()
						case "owner lost before sign":
							_ = f.manager.Stop(context.Background())
						}
						return BootstrapHostKeyObservation{target: target, public: ca.PublicKey().Marshal(), observedAt: now, validUntil: until}, nil
					},
					sign: func(signCtx context.Context, target osloginCertificateTarget) ([]byte, error) {
						calls++
						if len(j.records["dispatch"].data) == 0 || !j.unchanged() {
							return nil, errors.New("undurable dispatch")
						}
						key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(target.PublicKey))
						if err != nil {
							return nil, err
						}
						expiry := until
						if fault == "short certificate" {
							expiry = now.Add(45 * time.Second)
						}
						cert := &ssh.Certificate{Key: key, CertType: ssh.UserCert, ValidPrincipals: []string{"operator"}, ValidAfter: uint64(j.started.Unix()), ValidBefore: uint64(expiry.Unix())}
						if err := cert.SignCert(rand.Reader, ca); err != nil {
							return nil, err
						}
						certificate = ssh.MarshalAuthorizedKey(cert)
						switch fault {
						case "journal drift after sign":
							if err := tamper(); err != nil {
								return certificate, err
							}
						case "parent canceled during sign":
							cancel()
							select {
							case <-signCtx.Done():
								parentCancellationObserved = true
							case <-time.After(time.Second):
								return nil, errors.New("parent cancellation did not reach signing")
							}
						case "ambiguous":
							return certificate, errors.New("synthetic ambiguous response")
						case "expired after sign":
							at = until
						}
						return certificate, nil
					},
				}
				owner := f.owner
				if fault == "foreign owner" {
					owner = base.owner
				}
				if fault == "phase failed before" {
					s.failed = true
				}
				credential, issueErr := j.issue(context.Background(), owner, func() time.Time { return at }, actions)
				if fault == "parent canceled during sign" && !parentCancellationObserved {
					problem = "parent cancellation did not reach signing context"
					return errVMMaintenanceSession
				}
				success := fault == "none" || fault == "short certificate"
				wantCalls := 0
				switch fault {
				case "none", "short certificate", "journal drift after sign", "parent canceled during sign", "ambiguous", "expired after sign":
					wantCalls = 1
				}
				if calls != wantCalls {
					problem = fmt.Sprintf("sign calls %d want %d", calls, wantCalls)
					return errVMMaintenanceSession
				}
				if success {
					expiry := until.Truncate(time.Second)
					if fault == "short certificate" {
						expiry = now.Add(45 * time.Second).Truncate(time.Second)
					}
					if issueErr != nil || !credential.matches(h, a, now) || !credential.access.ExpiresAt.Equal(expiry) || credential.access.ExpiresAt.Sub(j.started) > 5*time.Minute {
						problem = fmt.Sprintf("valid credential: err=%v matches=%v expiryMatch=%v overlong=%v ready=%v parentFailed=%v", issueErr, credential.matches(h, a, now), credential.access.ExpiresAt.Equal(expiry), credential.access.ExpiresAt.Sub(j.started) > 5*time.Minute, len(j.records["ready"].data) > 0, s.failed)
						return errVMMaintenanceSession
					}
				} else if issueErr == nil || credential.access.Signer != nil || !s.failed {
					problem = "failed credential retained authority"
					return errVMMaintenanceSession
				}
				if wantCalls == 1 && len(j.records["result"].data) == 0 {
					problem = "response not preserved"
					return errVMMaintenanceSession
				}
				for _, record := range j.records {
					if len(certificate) > 0 && bytes.Contains(record.data, bytes.TrimSpace(certificate)) || bytes.Contains(record.data, []byte("PRIVATE KEY")) {
						problem = "secret persisted"
						return errVMMaintenanceSession
					}
				}
				if _, err := j.issue(context.Background(), owner, f.clock, actions); err == nil || calls != wantCalls {
					problem = "credential issuance replayed"
					return errVMMaintenanceSession
				}
				if credential.matches(h, a, now) {
					problem = "revoked phase credential remains usable"
					return errVMMaintenanceSession
				}
				checked = true
				return errVMMaintenanceSession
			})
			if err == nil || !checked || problem != "" {
				t.Fatal(fault, problem, err)
			}
		})
	}
}
