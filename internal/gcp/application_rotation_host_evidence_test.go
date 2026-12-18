// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestApplicationRotationHostEvidenceReadRequiresContinuousIdentity(t *testing.T) {
	for _, fault := range []string{"none", "identity-before", "identity-after", "profile-error", "profile-user", "profile-user-id", "profile-uid", "profile-gid", "profile-digest", "profile-account", "profile-old", "profile-future", "profile-long", "pin-error", "pin-key", "pin-target", "pin-old", "pin-future", "pin-long", "prior-expiry-profile", "prior-expiry-pin", "prior-expiry-final", "new-expiry-final", "cancel", "clock-backwards", "guard", "guard-expiry"} {
		t.Run(fault, func(t *testing.T) {
			start := time.Now().UTC()
			now := start
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			previous := OSLoginIdentity{account: "operator@example.invalid", project: "example-project", userID: "12345678901", username: "example_operator", uid: 1234, gid: 1234, digest: strings.Repeat("a", 64), observedAt: start.Add(-time.Second), validUntil: start.Add(20 * time.Second)}
			pinned := BootstrapHostKeyObservation{target: BootstrapHostKeyTarget{Account: previous.account, Project: previous.project, InstanceID: "12345678901"}, public: []byte("fictional-key"), observedAt: start.Add(-time.Second), validUntil: previous.validUntil}
			calls := 0
			read := growthGuestReads{
				identity: func(context.Context) (string, error) {
					calls++
					if fault == "identity-before" && calls == 1 || fault == "identity-after" && calls == 2 {
						return "999", nil
					}
					if calls == 2 {
						if fault == "prior-expiry-final" {
							now = previous.validUntil
						}
						if fault == "new-expiry-final" {
							now = start.Add(4 * time.Second)
						}
						if fault == "cancel" {
							cancel()
						}
						if fault == "clock-backwards" {
							now = start
						}
					}
					return "123", nil
				},
				profile: func(context.Context) (OSLoginIdentity, error) {
					now = start.Add(time.Second)
					p := previous
					p.observedAt, p.validUntil = now, now.Add(time.Minute)
					switch fault {
					case "profile-error":
						return OSLoginIdentity{}, errors.New("private provider text")
					case "profile-user":
						p.username = "foreign"
					case "profile-user-id":
						p.userID = "99999999999"
					case "profile-uid":
						p.uid++
					case "profile-gid":
						p.gid++
					case "profile-digest":
						p.digest = strings.Repeat("b", 64)
					case "profile-account":
						p.account = "other@example.invalid"
					case "profile-old":
						p.observedAt = start.Add(-time.Nanosecond)
					case "profile-future":
						p.observedAt = now.Add(time.Second)
					case "profile-long":
						p.validUntil = p.validUntil.Add(time.Nanosecond)
					case "prior-expiry-profile":
						now = previous.validUntil
					case "new-expiry-final":
						p.validUntil = start.Add(4 * time.Second)
					}
					return p, nil
				},
				pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
					if target != pinned.target {
						t.Fatal("wrong original target")
					}
					now = start.Add(2 * time.Second)
					p := pinned
					p.observedAt, p.validUntil = now, now.Add(time.Minute)
					switch fault {
					case "pin-error":
						return BootstrapHostKeyObservation{}, errors.New("private provider text")
					case "pin-key":
						p.public = []byte("foreign-key")
					case "pin-target":
						p.target.InstanceID = "999"
					case "pin-old":
						p.observedAt = start.Add(-time.Nanosecond)
					case "pin-future":
						p.observedAt = now.Add(time.Second)
					case "pin-long":
						p.validUntil = p.validUntil.Add(time.Nanosecond)
					case "prior-expiry-pin":
						now = pinned.validUntil
					}
					return p, nil
				},
			}
			guard := func() bool {
				if fault == "guard-expiry" && calls == 2 {
					now = pinned.validUntil
				}
				return fault != "guard" || calls == 0
			}
			profile, pin, err := readApplicationRotationHostEvidence(ctx, previous, pinned, "123", read, func() time.Time { return now }, guard)
			if (err == nil) != (fault == "none") {
				t.Fatal("decision", err)
			}
			if err != nil {
				if profile.digest != "" || len(pin.public) != 0 || strings.Contains(err.Error(), "private provider text") {
					t.Fatal("partial or sensitive evidence")
				}
			} else if calls != 2 || profile.digest != previous.digest || string(pin.public) != string(pinned.public) || !profile.validUntil.After(previous.validUntil) || !pin.validUntil.After(pinned.validUntil) {
				t.Fatal("missing refreshed identity")
			}
		})
	}
}

func TestApplicationRotationHostEvidenceCannotRestoreCustody(t *testing.T) {
	for _, h := range []*ApplicationRotationHost{nil, {}} {
		if got, err := h.RefreshHostEvidence(context.Background()); err == nil || got.SHA256() != "" || len(got.JSON()) != 0 {
			t.Fatal("missing session supplied evidence")
		}
	}
}
