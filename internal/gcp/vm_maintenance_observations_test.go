// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"golang.org/x/crypto/ssh"
)

func originalMaintenanceQuietPreview(t *testing.T, b *diskGrowthBasis) originalVMMaintenanceQuiescence {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	cfg := b.boot.grant.Configuration()
	controlTarget := hosttransport.ControlReadTarget{Control: cfg.Control, InstanceID: b.source.host.Instance.ID, Instance: b.source.host.Instance.Name, Zone: b.source.host.Zone, ServiceAccount: cfg.Resources.ServiceAccount}
	access := hosttransport.Request{SessionKeySHA256: b.boot.grant.SessionKeySHA256(), User: "operator", Stack: b.source.inputs.StackDirectory, ReleaseSHA256: b.source.inputs.Executor.BundleSHA256, HostKey: signer.PublicKey(), Signer: signer, ExpiresAt: time.Now().UTC().Add(50 * time.Second).Truncate(time.Second), ControlRead: &controlTarget}
	quiet, err := observeOriginalVMMaintenanceQuiescence(context.Background(), b, access, func() time.Time { return time.Now().UTC() }, growthGuestReads{
		identity: func(context.Context) (string, error) { return b.source.number, nil },
		profile: func(context.Context) (OSLoginIdentity, error) {
			at := time.Now().UTC()
			return OSLoginIdentity{account: b.source.inputs.Account, project: b.source.inputs.Project, username: access.User, digest: backupHash([]byte("profile")), observedAt: at, validUntil: access.ExpiresAt}, nil
		},
		pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
			at := time.Now().UTC()
			return BootstrapHostKeyObservation{target: target, public: signer.PublicKey().Marshal(), observedAt: at, validUntil: access.ExpiresAt}, nil
		},
		connect: func(context.Context) (net.Conn, error) {
			return originalMaintenanceQuiescenceConnection(t, signer, b, 1), nil
		},
	})
	if err != nil {
		t.Fatal("authenticated preview", err)
	}
	return quiet
}

func TestOriginalVMMaintenanceObservationsBindReviewToFreshProviderAndHost(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	b, review, fixtureNow := originalMaintenanceFixture(t)
	quiet := originalMaintenanceQuietPreview(t, b)
	now := time.Now().UTC()
	if now.Before(fixtureNow) {
		t.Fatal("fixture clock ahead of the host")
	}
	until := now.Add(time.Minute)
	recovery := originalVMMaintenanceRecovery{"", b.sourceSHA, b.recovery.digest, backupHash([]byte("route")), backupHash([]byte("protection")), now, until}
	compute := originalVMMaintenanceCompute{"", backupHash([]byte("instance")), HostDiskCapacityBinding{HostDiskBinding{b.source.host, now, until}, b.source.boot, b.source.data}, now, until}
	raw, digest, err := originalMaintenanceResourceSnapshot(b, recovery, compute, quiet)
	if err != nil || len(raw) == 0 || digest != backupHash(raw) {
		t.Fatal("resource snapshot", err)
	}
	review.ServiceEvidenceSHA256, review.ResourceObservationSHA256 = quiet.RecordsSHA256(), digest
	h, err := readOriginalVMMaintenanceHistory(b.source.directory, growthSourceJSON(t, review), now)
	if err != nil {
		t.Fatal("final reviewed history", err)
	}
	draft, ok := h.observationDraft(now)
	if !ok || draft.review.ServiceEvidenceSHA256 != originalMaintenancePreviewHash || draft.review.ResourceObservationSHA256 != originalMaintenancePreviewHash {
		t.Fatal("in-process observation draft")
	}
	recovery.historyDigest, compute.historyDigest = draft.digest, draft.digest
	bound, err := bindOriginalVMMaintenanceObservations(h, recovery, compute, quiet, now)
	if err != nil || !bound.current(h, now) || !bytes.Equal(bound.JSON(), raw) || bound.current(h, quiet.validUntil) {
		t.Fatal("review did not bind its fresh resources", err)
	}
	copyJSON := bound.JSON()
	copyJSON[0] = '!'
	if bound.JSON()[0] != '{' {
		t.Fatal("resource evidence alias")
	}
	for _, fault := range []string{"ledger", "resource", "instance", "route", "capacity", "host document", "expired recovery", "expired host", "foreign review"} {
		t.Run(fault, func(t *testing.T) {
			candidate := *h
			r, c, q := recovery, compute, quiet
			switch fault {
			case "ledger":
				candidate.review.ServiceEvidenceSHA256 = backupHash([]byte("foreign ledger"))
			case "resource":
				candidate.review.ResourceObservationSHA256 = backupHash([]byte("foreign resource"))
			case "instance":
				c.instanceSHA = backupHash([]byte("foreign instance"))
			case "route":
				r.routeSHA = backupHash([]byte("foreign route"))
			case "capacity":
				c.capacity.data.SizeGiB++
			case "host document":
				q.document = bytes.Clone(q.document)
				q.document[0] = '!'
			case "expired recovery":
				r.validUntil = now
			case "expired host":
				q.validUntil = now
			case "foreign review":
				candidate.digest = backupHash([]byte("foreign review"))
			}
			if got, err := bindOriginalVMMaintenanceObservations(&candidate, r, c, q, now); err == nil || got.current(&candidate, now) {
				t.Fatal("drifted review or evidence accepted", fault)
			}
		})
	}
}
