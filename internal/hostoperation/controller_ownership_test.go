// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func controllerClaimFixture(t *testing.T) (*Claim, ed25519.PrivateKey) {
	t.Helper()
	root, request, release, now := fixture(t)
	pub, key, a := admissionFixture(t, request, now)
	verified := signAdmission(t, pub, key, a, now)
	c, err := acquireOnHostAdmitted(context.Background(), root, request, release, now, fixtureMetadataClient(), verified)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, key
}
func controllerProof(c *Claim, now time.Time) ControllerOwnershipProof {
	return ControllerOwnershipProof{"HostControllerOwnershipV1", c.Digest(), c.controller.origin, strings.Repeat("f", 64), c.controller.sequence + 1, now, now.Add(20 * time.Second)}
}
func signedControllerProof(t *testing.T, key ed25519.PrivateKey, p ControllerOwnershipProof) ([]byte, []byte) {
	t.Helper()
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return data, ed25519.Sign(key, data)
}
func TestControllerOwnershipRejectsInvalidRefreshWithoutExtending(t *testing.T) {
	for _, fault := range []string{"signature", "claim", "lineage", "evidence", "sequence", "schema", "expired", "future", "long", "request expiry", "duplicate", "unknown", "case", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, key := controllerClaimFixture(t)
			now := time.Now().UTC()
			p := controllerProof(c, now)
			switch fault {
			case "claim":
				p.ClaimSHA256 = strings.Repeat("a", 64)
			case "lineage":
				p.AdmissionOwnershipSHA256 = strings.Repeat("b", 64)
			case "evidence":
				p.OwnershipSHA256 = ""
			case "sequence":
				p.Sequence = 2
			case "schema":
				p.Schema = "HostInitializationAdmissionV1"
			case "expired":
				p.ValidUntil = now
			case "future":
				p.ObservedAt = now.Add(time.Second)
			case "long":
				p.ValidUntil = now.Add(MaxOwnershipProofValidity + time.Second)
			case "request expiry":
				p.ValidUntil = c.record.Request.ExpiresAt.Add(time.Second)
			}
			data, signature := signedControllerProof(t, key, p)
			switch fault {
			case "signature":
				signature[0] ^= 1
			case "duplicate":
				data = append([]byte(`{"sequence":1,`), data[1:]...)
			case "unknown":
				data = append([]byte(`{"unknown":true,`), data[1:]...)
			case "case":
				data = bytes.Replace(data, []byte(`"schema"`), []byte(`"Schema"`), 1)
			}
			if fault == "duplicate" || fault == "unknown" || fault == "case" {
				signature = ed25519.Sign(key, data)
			}
			until := c.controller.until
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if c.RefreshControllerOwnership(ctx, data, signature, now) == nil {
				t.Fatal("invalid proof accepted")
			}
			if c.controller.sequence != 0 || c.controller.until != until {
				t.Fatal("invalid proof changed authority")
			}
			if _, err := c.root.Lstat("controller.ownership.00000000000000000001.json"); !os.IsNotExist(err) {
				t.Fatal("invalid proof wrote evidence")
			}
		})
	}
}
func TestControllerOwnershipRefreshIsDurableAndCannotReplay(t *testing.T) {
	c, key := controllerClaimFixture(t)
	now := time.Now().UTC()
	p := controllerProof(c, now)
	data, signature := signedControllerProof(t, key, p)
	if err := c.RefreshControllerOwnership(context.Background(), data, signature, now); err != nil {
		t.Fatal(err)
	}
	if c.controller.sequence != 1 || c.check(context.Background(), time.Now().UTC()) != nil {
		t.Fatal("fresh proof did not enable claim")
	}
	if c.RefreshControllerOwnership(context.Background(), data, signature, time.Now().UTC()) == nil {
		t.Fatal("replayed proof accepted")
	}
	if err := c.root.WriteFile(c.controller.recordName, []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if c.check(context.Background(), time.Now().UTC()) == nil || !c.controller.lost {
		t.Fatal("proof tampering did not fence mutation")
	}
}
func TestControllerOwnershipGapCannotBeRevivedAndReceiptsRemainPossible(t *testing.T) {
	c, key := controllerClaimFixture(t)
	now := time.Now().UTC()
	c.controller.until = now.Add(-time.Second)
	data, signature := signedControllerProof(t, key, controllerProof(c, now))
	if c.RefreshControllerOwnership(context.Background(), data, signature, now) == nil || !c.controller.lost {
		t.Fatal("expired lease revived")
	}
	if c.check(context.Background(), now) == nil {
		t.Fatal("expired lease authorized dispatch")
	}
	if err := c.checkOwnership(context.Background()); err != nil {
		t.Fatal("lease loss erased local receipt custody", err)
	}
	if _, err := c.root.Lstat(claimName); err != nil {
		t.Fatal("lease loss removed durable claim")
	}
}
func TestControllerOwnershipAmbiguousWriteFencesClaim(t *testing.T) {
	c, key := controllerClaimFixture(t)
	now := time.Now().UTC()
	if err := c.root.WriteFile("controller.ownership.00000000000000000001.json", []byte("prior ambiguous record"), 0600); err != nil {
		t.Fatal(err)
	}
	data, signature := signedControllerProof(t, key, controllerProof(c, now))
	if c.RefreshControllerOwnership(context.Background(), data, signature, now) == nil || !c.controller.lost {
		t.Fatal("ambiguous record reused")
	}
	if c.check(context.Background(), time.Now().UTC()) == nil {
		t.Fatal("ambiguous write allowed dispatch")
	}
}
