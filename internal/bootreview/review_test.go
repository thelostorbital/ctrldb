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

func imageFixture(t *testing.T) (ImageDocument, ImageRequest, time.Time) {
	t.Helper()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	request := ImageRequest{"operator@example.test", "example-project", "ubuntu-os-cloud", "ubuntu-2204-lts", 20}
	image := Image{ID: "123456789", Name: "example-image", SelfLink: "https://www.googleapis.com/compute/v1/projects/ubuntu-os-cloud/global/images/example-image", Family: request.Family, CreationTimestamp: now.Add(-time.Hour), Status: "READY", Architecture: "X86_64", DiskSizeGb: "10"}
	image.GuestOsFeatures = append(image.GuestOsFeatures, struct {
		Type string `json:"type"`
	}{"UEFI_COMPATIBLE"})
	raw, err := json.Marshal(image)
	if err != nil {
		t.Fatal(err)
	}
	return ImageDocument{"BootImagePinV1", request.ImageProject, raw, now, now.Add(time.Minute)}, request, now
}
func TestSavedImageRejectsMalformedAndChangedIncarnations(t *testing.T) {
	doc, r, now := imageFixture(t)
	encode := func(d ImageDocument) []byte {
		t.Helper()
		b, e := json.Marshal(d)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	if until, err := InspectImage(encode(doc), r, now); err != nil || !until.Equal(doc.ValidUntil) {
		t.Fatal("valid review rejected", err)
	}
	// The planner pins the image for the client's evidence lifetime, which is
	// observation.MaxEvidenceLifetime in production; that window is admitted.
	full := doc
	full.ValidUntil = now.Add(observation.MaxEvidenceLifetime)
	if until, err := InspectImage(encode(full), r, now); err != nil || !until.Equal(full.ValidUntil) {
		t.Fatal("review for the full evidence lifetime rejected", err)
	}
	for _, fault := range []string{"duplicate", "unknown", "case", "zero-id", "overflow-id", "padded-size", "large-size", "foreign-link", "deprecated", "future-image", "missing-uefi", "duplicate-feature", "nested-unknown", "expired", "clock-regression", "long-window", "foreign-project"} {
		t.Run(fault, func(t *testing.T) {
			d := doc
			at := now
			var image Image
			if json.Unmarshal(d.Image, &image) != nil {
				t.Fatal("fixture")
			}
			switch fault {
			case "duplicate":
				d.Image = []byte(strings.Replace(string(d.Image), `"id":"123456789"`, `"id":"123456789","id":"123456789"`, 1))
			case "unknown":
				d.Image = []byte(strings.Replace(string(d.Image), `"id":`, `"foreign":true,"id":`, 1))
			case "case":
				d.Image = []byte(strings.Replace(string(d.Image), `"id":`, `"ID":`, 1))
			case "nested-unknown":
				d.Image = []byte(strings.Replace(string(d.Image), `"type":"UEFI_COMPATIBLE"`, `"type":"UEFI_COMPATIBLE","foreign":true`, 1))
			case "expired":
				at = d.ValidUntil
			case "clock-regression":
				at = now.Add(-time.Nanosecond)
			case "long-window":
				d.ValidUntil = now.Add(observation.MaxEvidenceLifetime + time.Nanosecond)
			case "foreign-project":
				d.ImageProject = "foreign-project"
			default:
				switch fault {
				case "zero-id":
					image.ID = "0"
				case "overflow-id":
					image.ID = "18446744073709551616"
				case "padded-size":
					image.DiskSizeGb = "010"
				case "large-size":
					image.DiskSizeGb = "21"
				case "foreign-link":
					image.SelfLink = "https://example.test/projects/ubuntu-os-cloud/global/images/example-image"
				case "deprecated":
					image.Deprecated = []byte(`{}`)
				case "future-image":
					image.CreationTimestamp = now.Add(time.Second)
				case "missing-uefi":
					image.GuestOsFeatures = nil
				case "duplicate-feature":
					image.GuestOsFeatures = append(image.GuestOsFeatures, image.GuestOsFeatures[0])
				}
				var err error
				d.Image, err = json.Marshal(image)
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := InspectImage(encode(d), r, at); err == nil {
				t.Fatal("unsafe saved image accepted")
			}
		})
	}
	raw := encode(doc)
	for _, bad := range [][]byte{nil, append(raw, '\n'), append(raw, raw...), []byte(strings.Repeat("x", 16385))} {
		if _, err := InspectImage(bad, r, now); err == nil {
			t.Fatal("noncanonical or oversized document accepted")
		}
	}
}
func TestSavedMetadataRejectsScopeTimeAndNoncanonicalData(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	original := MetadataDocument{"BootMetadataReviewV1", "operator@example.test", "example-project", "us-central1-a", strings.Repeat("a", 64), now, now.Add(MaxMetadataEvidenceLifetime)}
	raw, _ := json.Marshal(original)
	if _, err := InspectMetadata(raw, original.Account, original.Project, original.Zone, now); err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"account", "project", "zone", "hash", "schema", "long", "expired", "clock", "unknown", "duplicate"} {
		t.Run(fault, func(t *testing.T) {
			d := original
			at := now
			switch fault {
			case "account":
				d.Account = "another@example.test"
			case "project":
				d.Project = "another-project"
			case "zone":
				d.Zone = "us-central1-b"
			case "hash":
				d.SHA256 = "bad"
			case "schema":
				d.Schema = "BootMetadataEvidenceV1"
			case "long":
				d.ValidUntil = d.ValidUntil.Add(time.Nanosecond)
			case "expired":
				at = d.ValidUntil
			case "clock":
				at = now.Add(-time.Nanosecond)
			}
			b, _ := json.Marshal(d)
			if fault == "unknown" {
				b = []byte(strings.Replace(string(b), `"schema":`, `"unknown":true,"schema":`, 1))
			}
			if fault == "duplicate" {
				b = []byte(strings.Replace(string(b), `"account":`, `"account":"operator@example.test","account":`, 1))
			}
			if _, err := InspectMetadata(b, original.Account, original.Project, original.Zone, at); err == nil {
				t.Fatal("unsafe metadata review accepted")
			}
		})
	}
}
