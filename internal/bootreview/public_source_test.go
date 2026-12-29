// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package bootreview

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

func TestPublicSourceReviewBindsEveryScopeAndNestedWindow(t *testing.T) {
	image, r, now := imageFixture(t)
	imageRaw, _ := json.Marshal(image)
	policy := TrustedImagePolicyDocument{"TrustedImagePolicyV1", r.Account, r.Project, r.ImageProject, now, now.Add(30 * time.Second), json.RawMessage(`{"constraint":"constraints/compute.trustedImageProjects","listPolicy":{"allValues":"ALLOW"}}`)}
	for _, fault := range []string{"valid", "full lifetime", "long window", "account", "project", "publisher", "family", "image mismatch", "policy account", "policy project", "policy publisher", "policy expiry", "source expiry", "source before children", "future", "denied", "duplicate policy", "unknown policy", "unknown root", "duplicate root"} {
		t.Run(fault, func(t *testing.T) {
			p := policy
			want := imageRaw
			d := PublicBootSourceDocument{"PublicBootSourceV1", r.Account, r.Project, r.ImageProject, r.Family, imageRaw, nil, now, now.Add(20 * time.Second)}
			switch fault {
			case "full lifetime":
				// Production observes the pin, the policy and the source for
				// observation.MaxEvidenceLifetime.
				pin := image
				pin.ValidUntil = now.Add(observation.MaxEvidenceLifetime)
				want, _ = json.Marshal(pin)
				d.Image = want
				p.ValidUntil = pin.ValidUntil
				d.ValidUntil = pin.ValidUntil
			case "long window":
				p.ValidUntil = now.Add(observation.MaxEvidenceLifetime + time.Nanosecond)
				d.ValidUntil = p.ValidUntil
			case "account":
				d.Account = "other@example.test"
			case "project":
				d.Project = "other-project"
			case "publisher":
				d.ImageProject = "other-images"
			case "family":
				d.Family = "other-family"
			case "image mismatch":
				d.Image = json.RawMessage(strings.ReplaceAll(string(imageRaw), "example-image", "other-image"))
			case "policy account":
				p.Account = "other@example.test"
			case "policy project":
				p.Project = "other-project"
			case "policy publisher":
				p.Publisher = "other-images"
			case "policy expiry":
				p.ValidUntil = now.Add(10 * time.Second)
			case "source expiry":
				d.ValidUntil = now
			case "source before children":
				d.ObservedAt = now.Add(time.Second)
			case "future":
				p.ObservedAt = now.Add(time.Second)
			case "denied":
				p.EffectivePolicy = json.RawMessage(strings.Replace(string(p.EffectivePolicy), "ALLOW", "DENY", 1))
			case "duplicate policy":
				p.EffectivePolicy = json.RawMessage(strings.Replace(string(p.EffectivePolicy), `"allValues":"ALLOW"`, `"allValues":"ALLOW","allValues":"ALLOW"`, 1))
			case "unknown policy":
				p.EffectivePolicy = json.RawMessage(strings.Replace(string(p.EffectivePolicy), `"listPolicy":`, `"unknown":true,"listPolicy":`, 1))
			}
			d.EffectivePolicy, _ = json.Marshal(p)
			raw, _ := json.Marshal(d)
			if fault == "unknown root" {
				raw = []byte(strings.Replace(string(raw), `"Schema":`, `"Unknown":true,"Schema":`, 1))
			}
			if fault == "duplicate root" {
				raw = []byte(strings.Replace(string(raw), `"Schema":"PublicBootSourceV1"`, `"Schema":"PublicBootSourceV1","Schema":"PublicBootSourceV1"`, 1))
			}
			until, err := InspectPublicSource(raw, r, want, now)
			if fault == "valid" || fault == "full lifetime" {
				if err != nil || !until.Equal(d.ValidUntil) {
					t.Fatal("valid source review refused", err)
				}
			} else if err == nil {
				t.Fatal("invalid source review accepted", fault)
			}
		})
	}
}
