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
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"golang.org/x/crypto/ssh"
)

func TestApplicationRotationCredentialJournalSingleAttempt(t *testing.T) {
	base, _, now := originalRotationAccessFixture(t)
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	for index, fault := range []string{"none", "login refused", "login foreign", "profile stale", "pin foreign", "cancel before", "cancel before sign", "no owner", "owner lost", "intent tampered", "result collision", "late result collision", "ambiguous", "malformed certificate", "wrong principal", "expired after sign", "cancel after sign", "source changed", "clock reversed", "short certificate"} {
		t.Run(fault, func(t *testing.T) {
			h := *base
			h.review.OperationID = fmt.Sprintf("op-%016x", index+900)
			raw, err := json.Marshal(h.review)
			if err != nil {
				t.Fatal(err)
			}
			h.digest = backupHash(raw)
			a, err := control.PrepareApplicationRotationApproval(raw, h.review.OperationID, h.review.Account, h.digest, h.review.Environment, now)
			if err != nil {
				t.Fatal(err)
			}
			h.approval = a
			s := h.application.source
			var tick atomic.Int64
			clock := func() time.Time { return now.Add(time.Duration(tick.Add(1)) * time.Microsecond) }
			store, err := control.NewEnvironmentLockStore(control.NewMemoryControlStoreWithClock(clock), a.Scope().Environment)
			if err != nil {
				t.Fatal(err)
			}
			holder := control.BootstrapHolderV1{Account: a.Scope().Account, WorkstationID: "ws-" + strings.Repeat("3", 32), Hostname: "inspection.example.invalid", PID: 4242, SessionID: strings.Repeat("1", 32)}
			manager, err := control.AcquireApprovedDeploymentOwnership(control.DeploymentAcquisitionOptions{Context: context.Background(), Approval: a, Holder: holder, Directory: s.directory, Store: store, Revalidator: &resizeAdmissionFixture{now: now}, CLIVersion: "v0.0.0-test", Clock: clock})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = manager.Stop(context.Background()) }()
			owner, err := control.BindDeploymentOwnership(context.Background(), manager, a.Scope())
			if err != nil {
				t.Fatal(err)
			}
			until := now.Add(4 * time.Minute).Truncate(time.Second)
			j, err := prepareApplicationRotationCredentialJournal(s.directory, &h, a, now, until)
			if err != nil {
				t.Fatal("prepare", err)
			}
			if _, err := prepareApplicationRotationCredentialJournal(s.directory, &h, a, now, until); err == nil {
				t.Fatal("journal reopened")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			at := now
			calls := 0
			var certificate []byte
			// Synthetic opaque provider admissions isolate the journal/ownership boundary.
			// Their production readers are exercised by cloud/login observation tests.
			actions := rotationCredentialCalls{
				login: func(context.Context) (applicationRotationLoginAdmission, error) {
					v := applicationRotationLoginAdmission{document: []byte(`{"schema":"SyntheticLoginAdmission"}`), reviewSHA: h.digest, approvalSHA: a.Scope().EnvelopeSHA256, sourceSHA: h.sourceSHA, observedAt: now, validUntil: until}
					if fault == "login refused" {
						return v, errors.New("synthetic")
					}
					if fault == "login foreign" {
						v.approvalSHA = ""
					}
					return v, nil
				},
				profile: func(context.Context) (OSLoginIdentity, error) {
					v := OSLoginIdentity{account: s.inputs.Account, project: s.inputs.Project, username: "operator", digest: strings.Repeat("a", 64), observedAt: now, validUntil: until}
					if fault == "profile stale" {
						v.validUntil = now
					}
					return v, nil
				},
				pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
					v := BootstrapHostKeyObservation{target: target, public: ca.PublicKey().Marshal(), observedAt: now, validUntil: until}
					switch fault {
					case "pin foreign":
						v.target.InstanceID = "999"
					case "cancel before sign":
						cancel()
					case "owner lost":
						_ = manager.Stop(context.Background())
					case "source changed":
						h.sourceSHA = ""
					case "clock reversed":
						at = now.Add(-time.Second)
					}
					return v, nil
				},
				sign: func(_ context.Context, target osloginCertificateTarget) ([]byte, error) {
					calls++
					if len(j.records["dispatch"].data) == 0 || !j.unchanged() {
						t.Fatal("undurable signing")
					}
					if target.Account != s.inputs.Account || target.Project != s.inputs.Project || target.Region != s.inputs.Region || target.Zone != s.host.Zone || target.InstanceID != s.host.Instance.ID || target.ServiceAccount != s.inputs.ServiceAccount {
						t.Fatal("wrong signing target")
					}
					key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(target.PublicKey))
					if err != nil {
						t.Fatal(err)
					}
					cert := &ssh.Certificate{Key: key, CertType: ssh.UserCert, ValidPrincipals: []string{"operator"}, ValidAfter: uint64(now.Add(-time.Second).Unix()), ValidBefore: uint64(until.Unix())}
					if fault == "short certificate" {
						cert.ValidBefore = uint64(now.Add(45 * time.Second).Unix())
					}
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
			case "none", "short certificate", "ambiguous", "malformed certificate", "wrong principal", "expired after sign", "cancel after sign", "late result collision":
				wantCalls = 1
			}
			if calls != wantCalls {
				t.Fatalf("sign calls %d want %d", calls, wantCalls)
			}
			if fault == "none" || fault == "short certificate" {
				wantUntil := until
				if fault == "short certificate" {
					wantUntil = now.Add(45 * time.Second).Truncate(time.Second)
				}
				if err != nil || !credential.matches(&h, a, now) || credential.access.ExpiresAt != wantUntil {
					t.Fatal("valid credential refused", err)
				}
				if !applicationRotationAccessMatches(&h, credential.access, now) {
					t.Fatal("missing control identity")
				}
				if err := os.WriteFile(j.path("ready"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
				if credential.matches(&h, a, now) {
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

func TestApplicationRotationCredentialRejectsMissingAuthority(t *testing.T) {
	ctx := context.Background()
	var journal *applicationRotationCredentialJournal
	if _, err := journal.issue(ctx, nil, time.Now, rotationCredentialCalls{}); err == nil {
		t.Fatal("nil journal accepted")
	}
	for _, client := range []*ReadClient{nil, {}, {boundary: &processBoundary{}, clock: time.Now}} {
		if _, err := client.issueApplicationRotationCredential(ctx, &applicationRotationCredentialJournal{}, nil); err == nil {
			t.Fatal("missing approved owner accepted")
		}
	}
}
