// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"golang.org/x/crypto/ssh"
	"net"
	"strings"
	"testing"
	"time"
)

func growthQuiescenceConnection(t *testing.T, signer ssh.Signer, b *diskGrowthBasis) net.Conn {
	t.Helper()
	return growthInspectionConnection(t, signer, func(command string) []byte {
		expected := "/usr/bin/sudo -n -- " + b.source.inputs.StackDirectory + "/.release-" + b.source.inputs.Executor.BundleSHA256 + "/ctrldb-agent inspect-automation-quiescence --stack " + b.source.inputs.StackDirectory + " --session-key-sha256 " + b.boot.grant.SessionKeySHA256()
		if command != expected {
			t.Error("unexpected native inspection command")
			return nil
		}
		now := time.Now().UTC()
		cfg := b.boot.grant.Configuration()
		report := hostoperation.AutomationQuiescenceObservation{Schema: "HostAutomationQuiescenceV1", AuthorizationSHA256: b.boot.grant.SHA256(), Control: cfg.Control, Resources: cfg.Resources, StorageConfigurationSHA256: b.boot.storage.SHA256(), RecordsSHA256: strings.Repeat("a", 64), ObservedAt: now, ValidUntil: now.Add(30 * time.Second)}
		raw, _ := json.Marshal(report)
		return raw
	})
}
func growthQuiescenceFixture(t *testing.T, b *diskGrowthBasis, a control.DeploymentApproval, access hosttransport.Request, signer ssh.Signer) diskGrowthQuiescenceInspection {
	t.Helper()
	access.SessionKeySHA256 = b.boot.grant.SessionKeySHA256()
	result, err := observeGrowthQuiescence(context.Background(), b, a, access, func() time.Time { return time.Now().UTC() }, growthGuestReads{
		identity: func(context.Context) (string, error) { return b.source.number, nil },
		profile: func(context.Context) (OSLoginIdentity, error) {
			return OSLoginIdentity{account: b.source.inputs.Account, project: b.source.inputs.Project, username: access.User, digest: strings.Repeat("a", 64), observedAt: time.Now().UTC(), validUntil: access.ExpiresAt}, nil
		},
		pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
			return BootstrapHostKeyObservation{target: target, public: signer.PublicKey().Marshal(), observedAt: time.Now().UTC(), validUntil: access.ExpiresAt}, nil
		},
		connect: func(context.Context) (net.Conn, error) { return growthQuiescenceConnection(t, signer, b), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}
func TestDiskGrowthQuiescenceBindsOriginalEnrollmentAndFreshHost(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	f := growthReviewFixture(t)
	f.capacity.attachment.validUntil = f.now.Add(time.Minute)
	f.available.ValidUntil = f.now.Add(time.Minute)
	f.protection.ValidUntil = f.now.Add(time.Minute)
	proposal, err := assembleDiskGrowthReview(f.basis, f.operation, f.next, f.capacity, f.available, f.protection, f.monthly, f.now)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(proposal.review)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := proposal.review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	a, err := control.PrepareDiskGrowthApproval(raw, f.operation, f.basis.source.inputs.Account, digest, proposal.review.Environment, f.now)
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	access := hosttransport.Request{SessionKeySHA256: f.basis.boot.grant.SessionKeySHA256(), User: "operator", Stack: f.basis.source.inputs.StackDirectory, ReleaseSHA256: f.basis.source.inputs.Executor.BundleSHA256, HostKey: signer.PublicKey(), Signer: signer, ExpiresAt: f.now.Add(50 * time.Second).Truncate(time.Second)}
	_, otherPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := ssh.NewSignerFromKey(otherPrivate)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "identity after", "identity before", "profile error", "wrong user", "stale profile", "old profile", "pin error", "wrong pin", "old pin", "stale pin", "connect error", "cancel before", "cancel during", "clock reversal", "expiry", "source digest", "wrong stack", "wrong release", "wrong host key"} {
		t.Run(fault, func(t *testing.T) {
			b := *f.basis
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "cancel before" {
				cancel()
			}
			identities, connections := 0, 0
			at := time.Now().UTC()
			clock := func() time.Time { return at }
			// Transport timestamps use the real clock. Keep completion monotonic while
			// injecting faults only at provider boundaries.
			if fault == "none" || fault == "identity after" {
				clock = func() time.Time { return time.Now().UTC() }
			}
			candidate := access
			if fault == "wrong stack" {
				candidate.Stack = "/opt/foreign"
			}
			if fault == "wrong release" {
				candidate.ReleaseSHA256 = strings.Repeat("f", 64)
			}
			if fault == "wrong host key" {
				candidate.HostKey = otherSigner.PublicKey()
			}
			result, err := observeGrowthQuiescence(ctx, &b, a, candidate, clock, growthGuestReads{
				identity: func(context.Context) (string, error) {
					identities++
					if fault == "identity before" || fault == "identity after" && identities == 2 {
						return "999", nil
					}
					return b.source.number, nil
				},
				profile: func(context.Context) (OSLoginIdentity, error) {
					if fault == "profile error" {
						return OSLoginIdentity{}, errors.New("synthetic")
					}
					start := clock()
					p := OSLoginIdentity{account: b.source.inputs.Account, project: b.source.inputs.Project, username: access.User, digest: strings.Repeat("a", 64), observedAt: start, validUntil: access.ExpiresAt.Add(-5 * time.Second)}
					if fault == "wrong user" {
						p.username = "foreign"
					}
					if fault == "stale profile" {
						p.validUntil = start
					}
					if fault == "old profile" {
						p.observedAt = start.Add(-time.Hour)
					}
					return p, nil
				},
				pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
					if fault == "pin error" {
						return BootstrapHostKeyObservation{}, errors.New("synthetic")
					}
					start := clock()
					p := BootstrapHostKeyObservation{target: target, public: signer.PublicKey().Marshal(), observedAt: start, validUntil: access.ExpiresAt.Add(-10 * time.Second)}
					if fault == "wrong pin" {
						p.target.InstanceID = "999"
					}
					if fault == "old pin" {
						p.observedAt = start.Add(-time.Hour)
					}
					if fault == "stale pin" {
						p.validUntil = start
					}
					if fault == "cancel during" {
						cancel()
					}
					if fault == "clock reversal" {
						at = start.Add(-time.Second)
					}
					if fault == "expiry" {
						at = access.ExpiresAt
					}
					if fault == "source digest" {
						b.sourceSHA = ""
					}
					return p, nil
				},
				connect: func(context.Context) (net.Conn, error) {
					connections++
					if fault == "connect error" {
						return nil, errors.New("synthetic")
					}
					return growthQuiescenceConnection(t, signer, &b), nil
				},
			})
			if fault == "none" {
				if err != nil || !result.matches(&b, a, time.Now().UTC()) || identities != 2 || connections != 1 || result.validUntil.After(time.Now().UTC().Add(30*time.Second)) {
					t.Fatal("bound native inspection", err)
				}
				receipt := result.JSON()
				receipt[0] = '!'
				if result.JSON()[0] != '{' {
					t.Fatal("guest receipt alias")
				}

			} else {
				if err == nil {
					t.Fatal("unsafe inspection accepted", fault)
				}
				if fault != "identity after" && fault != "connect error" && connections != 0 {
					t.Fatal("connected before provider admission")
				}
			}
		})
	}
	for _, expires := range []time.Time{f.now, a.ValidUntil().Add(time.Second), f.now.Add(6 * time.Minute), access.ExpiresAt.Add(time.Nanosecond)} {
		if _, _, err := growthGuestRequest(f.basis, a, expires, f.now); err == nil {
			t.Fatal("unapproved guest deadline")
		}
	}
}
