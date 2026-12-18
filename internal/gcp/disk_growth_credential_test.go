// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"golang.org/x/crypto/ssh"
)

func TestDiskGrowthCredentialJournalSingleAttempt(t *testing.T) {
	f := growthReviewFixture(t)
	proposal, err := assembleDiskGrowthReview(f.basis, f.operation, f.next, f.capacity, f.available, f.protection, f.monthly, f.now)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := proposal.review.SHA256()
	a, err := control.PrepareDiskGrowthApproval(proposal.JSON(), f.operation, f.basis.source.inputs.Account, digest, proposal.review.Environment, f.now)
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "cloud refused", "cloud stale", "login refused", "login foreign", "profile stale", "pin foreign", "cancel before", "cancel before sign", "no owner", "owner lost", "intent tampered", "result collision", "late result collision", "ambiguous", "malformed certificate", "wrong principal", "expired after sign", "cancel after sign", "source changed", "clock reversed"} {
		t.Run(fault, func(t *testing.T) {
			b := *f.basis
			var tick atomic.Int64
			clock := func() time.Time { return f.now.Add(time.Duration(tick.Add(1)) * time.Microsecond) }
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
			// As production: at most five minutes, within the approval.
			until := maintenanceEarliestDeadline(f.now, a.ValidUntil(), f.now.Add(5*time.Minute)).Truncate(time.Second)
			j, err := prepareDiskGrowthCredentialJournal(directory, &b, a, "", f.now, until)
			if err != nil {
				t.Fatal("prepare", err)
			}
			if _, err := prepareDiskGrowthCredentialJournal(directory, &b, a, "", f.now, until); err == nil {
				t.Fatal("journal reopened")
			}
			store, err := control.NewEnvironmentLockStore(control.NewMemoryControlStoreWithClock(clock), a.Scope().Environment)
			if err != nil {
				t.Fatal(err)
			}
			holder := control.BootstrapHolderV1{Account: a.Scope().Account, WorkstationID: "ws-" + strings.Repeat("3", 32), Hostname: "worker.example.invalid", PID: 4242, SessionID: strings.Repeat("1", 32)}
			manager, err := control.AcquireApprovedDeploymentOwnership(control.DeploymentAcquisitionOptions{Context: context.Background(), Approval: a, Holder: holder, Directory: directory, Store: store, Revalidator: &resizeAdmissionFixture{now: f.now}, CLIVersion: "v0.0.0-test", Clock: clock})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = manager.Stop(context.Background()) }()
			owner, err := control.BindDeploymentOwnership(context.Background(), manager, a.Scope())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			at := f.now
			calls := 0
			var certificate []byte
			// Synthetic opaque provider admissions isolate the journal/ownership boundary.
			// Their production readers are exercised by cloud/login observation tests.
			actions := growthCredentialCalls{
				cloud: func(context.Context) (growthCredentialAdmission, error) {
					v := diskGrowthCloudAdmission{document: []byte(`{"schema":"SyntheticCloudAdmission"}`), approvalSHA: a.Scope().EnvelopeSHA256, sourceSHA: b.sourceSHA, recoveryRecordsSHA: b.recoveryRecordsSHA, observedAt: f.now, validUntil: until}
					if fault == "cloud refused" {
						return v, errors.New("synthetic")
					}
					if fault == "cloud stale" {
						v.validUntil = f.now
					}
					return v, nil
				},
				login: func(context.Context) (diskGrowthLoginAdmission, error) {
					v := diskGrowthLoginAdmission{document: []byte(`{"schema":"SyntheticLoginAdmission"}`), approvalSHA: a.Scope().EnvelopeSHA256, sourceSHA: b.sourceSHA, observedAt: f.now, validUntil: until}
					if fault == "login refused" {
						return v, errors.New("synthetic")
					}
					if fault == "login foreign" {
						v.approvalSHA = ""
					}
					return v, nil
				},
				profile: func(context.Context) (OSLoginIdentity, error) {
					v := OSLoginIdentity{account: b.source.inputs.Account, project: b.source.inputs.Project, username: "operator", digest: strings.Repeat("a", 64), observedAt: f.now, validUntil: until}
					if fault == "profile stale" {
						v.validUntil = f.now
					}
					return v, nil
				},
				pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
					v := BootstrapHostKeyObservation{target: target, public: ca.PublicKey().Marshal(), observedAt: f.now, validUntil: until}
					switch fault {
					case "pin foreign":
						v.target.InstanceID = "999"
					case "cancel before sign":
						cancel()
					case "owner lost":
						_ = manager.Stop(context.Background())
					case "source changed":
						b.sourceSHA = ""
					case "clock reversed":
						at = f.now.Add(-time.Second)
					}
					return v, nil
				},
				sign: func(_ context.Context, target osloginCertificateTarget) ([]byte, error) {
					calls++
					if len(j.records["dispatch"].data) == 0 || !j.unchanged() {
						t.Fatal("undurable signing")
					}
					s := b.source
					if target.Account != s.inputs.Account || target.Project != s.inputs.Project || target.Region != s.inputs.Region || target.Zone != s.host.Zone || target.InstanceID != s.host.Instance.ID || target.ServiceAccount != s.inputs.ServiceAccount {
						t.Fatal("wrong signing target")
					}
					key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(target.PublicKey))
					if err != nil {
						t.Fatal(err)
					}
					cert := &ssh.Certificate{Key: key, CertType: ssh.UserCert, ValidPrincipals: []string{"operator"}, ValidAfter: uint64(f.now.Unix()), ValidBefore: uint64(until.Unix())}
					if fault == "wrong principal" {
						cert.ValidPrincipals = []string{"foreign"}
					}
					if err := cert.SignCert(rand.Reader, ca); err != nil {
						t.Fatal(err)
					}
					certificate = ssh.MarshalAuthorizedKey(cert)
					switch fault {
					case "ambiguous":
						return certificate, errors.New("synthetic uncertain response")
					case "malformed certificate":
						return []byte("bad"), nil
					case "expired after sign":
						at = until
					case "cancel after sign":
						cancel()
					case "late result collision":
						if err := os.WriteFile(j.path("result"), []byte(`{}`), 0600); err != nil {
							t.Fatal(err)
						}
					}
					return certificate, nil
				},
			}
			switch fault {
			case "cancel before":
				cancel()
			case "no owner":
				owner = nil
			case "intent tampered":
				if err := os.WriteFile(j.path("intent"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "result collision":
				if err := os.WriteFile(j.path("result"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			credential, err := j.issue(ctx, owner, func() time.Time { return at }, actions)
			wantCalls := 0
			switch fault {
			case "none", "ambiguous", "malformed certificate", "wrong principal", "expired after sign", "cancel after sign", "late result collision":
				wantCalls = 1
			}
			if calls != wantCalls {
				t.Fatalf("sign calls %d want %d", calls, wantCalls)
			}
			if fault == "none" {
				if err != nil || !credential.matches(&b, a, f.now) || credential.access.ExpiresAt != until {
					t.Fatal("valid credential refused", err)
				}
				client := &ReadClient{boundary: &processBoundary{}, clock: clock, evidenceTTL: time.Minute}
				monthly, increment := proposal.cost.CurrentJSON(), proposal.cost.IncrementJSON()
				issued := func(context.Context, diskGrowthCloudAdmission) (diskGrowthCredential, error) { return credential, nil }
				if _, err := newDiskGrowthExecutionGate(client, &b, a, monthly, increment, nil); err == nil {
					t.Fatal("execution constructor accepted no credential issuer")
				}
				gate, err := newDiskGrowthExecutionGate(client, &b, a, monthly, increment, issued)
				if err != nil || gate == nil {
					t.Fatal("execution constructor", err)
				}
				monthly[0], increment[0] = '!', '!'
				if gate.monthly[0] != '{' || gate.increment[0] != '{' {
					t.Fatal("receipt aliases")
				}
				if _, _, err := gate.revalidateDiskGrowth(ctx, control.DeploymentApproval{}); err == nil {
					t.Fatal("foreign approval")
				}
				if _, _, err := gate.revalidateDiskGrowth(ctx, a); err == nil {
					t.Fatal("gate replay")
				}
				if err := os.WriteFile(j.path("ready"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
				// The gate checks an issued credential (credential.matches) after
				// its cloud admission; a tampered journal fails that check.
				if credential.matches(&b, a, f.now) {
					t.Fatal("tampered credential accepted")
				}
			} else if err == nil || credential.access.Signer != nil {
				t.Fatal("unsafe credential returned")
			}
			if wantCalls == 1 && fault != "late result collision" && len(j.records["result"].data) == 0 {
				t.Fatal("response not journaled before refusal")
			}
			if _, err := j.issue(ctx, owner, clock, actions); err == nil || calls != wantCalls {
				t.Fatal("redispatched")
			}
			for _, record := range j.records {
				if len(certificate) > 0 && bytes.Contains(record.data, bytes.TrimSpace(certificate)) {
					t.Fatal("certificate persisted")
				}
				if bytes.Contains(record.data, []byte("PRIVATE KEY")) {
					t.Fatal("private key persisted")
				}
			}
		})
	}
}
