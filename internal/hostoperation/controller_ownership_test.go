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

func TestControllerOwnershipContinuousRefreshAcceptsWaitingCallerTimestamp(t *testing.T) {
	c, key := controllerClaimFixture(t)
	// A staging caller samples now before acquiring Claim.mu. Reproduce the
	// ordering where the refresh goroutine acquires it first, without sleeps.
	callerNow := time.Now().UTC()
	if err := c.check(context.Background(), callerNow); err != nil {
		t.Fatal(err)
	}
	refreshNow := time.Now().UTC()
	if !refreshNow.After(callerNow) {
		t.Fatal("test requires a later refresh observation")
	}
	data, signature := signedControllerProof(t, key, controllerProof(c, refreshNow))
	if err := c.RefreshControllerOwnership(context.Background(), data, signature, refreshNow); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.check(context.Background(), callerNow); err != nil {
		t.Fatal("continuous refresh fenced a caller waiting for the claim lock:", err)
	}
	if c.controller.lost {
		t.Fatal("continuous ownership was marked lost")
	}
}

func TestControllerOwnershipWaitingTimestampCannotBypassClockBoundaries(t *testing.T) {
	for _, fault := range []string{"before-admission", "zero", "caller-expired", "current-expired", "current-before-proof"} {
		t.Run(fault, func(t *testing.T) {
			c, key := controllerClaimFixture(t)
			callerNow := time.Now().UTC()
			refreshNow := time.Now().UTC()
			data, signature := signedControllerProof(t, key, controllerProof(c, refreshNow))
			if err := c.RefreshControllerOwnership(context.Background(), data, signature, refreshNow); err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "before-admission":
				callerNow = c.controller.continuousFrom.Add(-time.Nanosecond)
			case "zero":
				callerNow = time.Time{}
			case "caller-expired":
				callerNow = c.controller.until
			case "current-expired":
				// The caller timestamp remains in bounds, but the actual clock
				// is past the proof expiry when it acquires the lock.
				c.controller.until = callerNow
				callerNow = c.controller.continuousFrom
			case "current-before-proof":
				c.controller.observedAt = time.Now().UTC().Add(time.Minute)
			}
			c.mu.Lock()
			allowed := c.controllerAllows(callerNow)
			c.mu.Unlock()
			if allowed || !c.controller.lost || c.check(context.Background(), time.Now().UTC()) == nil {
				t.Fatal("invalid clock boundary did not fence the claim")
			}
			now := time.Now().UTC()
			data, signature = signedControllerProof(t, key, controllerProof(c, now))
			if c.RefreshControllerOwnership(context.Background(), data, signature, now) == nil || c.controller.sequence != 1 {
				t.Fatal("later proof resumed lost ownership")
			}
			if _, err := c.root.Lstat("controller.ownership.00000000000000000002.json"); !os.IsNotExist(err) {
				t.Fatal("rejected refresh wrote evidence")
			}
			if c.checkOwnership(context.Background()) != nil {
				t.Fatal("clock failure erased claim custody")
			}
		})
	}
}
