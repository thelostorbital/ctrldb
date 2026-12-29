// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
)

func TestImagePreparationRequiresPublishedLiveObservation(t *testing.T) {
	for _, r := range []*EngineObservation{nil, {}, {imagesAttempted: true}, {closed: true}} {
		if r.PrepareImages(context.Background()) == nil {
			t.Fatal("missing observation admitted image mutation")
		}
	}
	a := &engineImageAuthority{observation: &EngineObservation{}, reference: host.MongoImage}
	if a.BeforePull(context.Background(), host.MongoImage, "fictional-daemon-id") == nil || !a.attempted {
		t.Fatal("incomplete observation admitted image intent")
	}
	if a.BeforePull(context.Background(), host.MongoImage, "fictional-daemon-id") == nil {
		t.Fatal("reused image authority")
	}
}

// Fixture starts after the native proof, which cannot succeed on an operator
// workstation. This verifies durable result custody only, not a live image pull.
func TestEngineImageResultPreservesEvidenceAndFence(t *testing.T) {
	for _, fault := range []string{"", "expired", "schema", "reference", "daemon", "config", "future", "early", "active", "preexisting"} {
		t.Run(fault, func(t *testing.T) {
			f, installed, _ := startAuthorityFixture(t)
			started := time.Now().UTC().Add(-time.Second)
			a := &engineImageAuthority{observation: &EngineObservation{installed: installed}, reference: host.MongoImage, daemon: "fictional-daemon-id", attempted: true, started: started}
			receipt := hostdocker.ImageReceipt{Schema: "HostImageAvailabilityV1", DaemonID: a.daemon, Reference: host.MongoImage, ConfigDigest: host.MongoImageConfigDigest, ObservedAt: time.Now().UTC()}
			name := "engine.image.mongo.result.json"
			switch fault {
			case "expired":
				f.claim.record.Request.ExpiresAt = time.Now().Add(-time.Second)
			case "schema":
				receipt.Schema = "unknown"
			case "reference":
				receipt.Reference = host.PBMImage
			case "daemon":
				receipt.DaemonID = "other-daemon"
			case "config":
				receipt.ConfigDigest = "sha256:short"
			case "future":
				receipt.ObservedAt = time.Now().UTC().Add(time.Hour)
			case "early":
				receipt.ObservedAt = started.Add(-time.Second)
			case "active":
				f.claim.active = "other-step"
			case "preexisting":
				if err := f.claim.root.WriteFile(name, []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := a.RecordImage(context.Background(), receipt)
			success := fault == "" || fault == "expired"
			if (err == nil) != success {
				t.Fatal("incorrect image receipt acceptance", fault, err)
			}
			if success {
				if _, err := f.claim.root.Stat(name); err != nil {
					t.Fatal(err)
				}
				if !a.recorded || f.claim.active != engineStartStep || a.RecordImage(context.Background(), receipt) == nil {
					t.Fatal("receipt released fence or was replayed")
				}
			} else if fault != "preexisting" {
				if _, err := f.claim.root.Stat(name); !os.IsNotExist(err) {
					t.Fatal("invalid receipt recorded")
				}
			}
		})
	}
}

func TestPBMImageResultRequiresPinnedConfig(t *testing.T) {
	for _, tc := range []struct {
		name, digest string
		accepted     bool
	}{
		{"pinned", host.PBMImageConfigDigest, true},
		{"different", host.MongoImageConfigDigest, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, installed, _ := startAuthorityFixture(t)
			started := time.Now().UTC().Add(-time.Second)
			a := &engineImageAuthority{observation: &EngineObservation{installed: installed}, reference: host.PBMImage, daemon: "fictional-daemon-id", attempted: true, started: started}
			receipt := hostdocker.ImageReceipt{Schema: "HostImageAvailabilityV1", DaemonID: a.daemon, Reference: host.PBMImage, ConfigDigest: tc.digest, ObservedAt: time.Now().UTC()}
			err := a.RecordImage(context.Background(), receipt)
			if (err == nil) != tc.accepted || a.recorded != tc.accepted {
				t.Fatal("incorrect PBM image receipt acceptance", err)
			}
			_, err = f.claim.root.Stat("engine.image.pbm.result.json")
			if tc.accepted && err != nil || !tc.accepted && !os.IsNotExist(err) {
				t.Fatal("incorrect PBM image result custody", err)
			}
		})
	}
}
