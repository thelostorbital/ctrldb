// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func provisionedDiskFixture(t *testing.T) (provision.DiskCreationRequest, ComputeIdentity, string) {
	t.Helper()
	id := ComputeIdentity{"ctrldb-example-boot", "2001", fixedClock().Add(-time.Minute)}
	body := provisionedDiskBody{Name: id.Name, SizeGb: "20", Type: "projects/example-project/zones/us-central1-a/diskTypes/pd-balanced", SourceImage: "projects/example-images/global/images/example-image", Labels: map[string]string{"ctrldb": "example"}}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := provision.DiskCreationRequest{ResourceID: "boot-disk", Project: "example-project", Zone: "us-central1-a", Body: raw, ExpectedImage: &provision.DiskImageExpectation{Source: body.SourceImage, ID: "12345", CreatedAt: fixedClock().Add(-time.Hour)}}
	w := provisionedDiskWire{hostComputeWire: hostComputeWire{ID: id.ID, Name: id.Name, SelfLink: "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/disks/" + id.Name, Zone: "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a", Created: id.CreatedAt.Format(time.RFC3339Nano), Status: "READY"}, SizeGb: body.SizeGb, Type: "https://www.googleapis.com/compute/v1/" + body.Type, SourceImage: "https://www.googleapis.com/compute/v1/" + body.SourceImage, SourceImageID: "12345", Labels: body.Labels}
	raw, err = json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	return r, id, string(raw)
}
func TestProvisionedDiskReadback(t *testing.T) {
	for _, fault := range []string{"none", "replacement", "source-image", "size", "labels", "attached", "drift", "provider", "expired", "backward", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			r, id, raw := provisionedDiskFixture(t)
			changed := raw
			code := 0
			switch fault {
			case "replacement":
				changed = strings.Replace(raw, `"id":"2001"`, `"id":"2999"`, 1)
			case "source-image":
				changed = strings.Replace(raw, `"sourceImageId":"12345"`, `"sourceImageId":"12346"`, 1)
			case "size":
				changed = strings.Replace(raw, `"sizeGb":"20"`, `"sizeGb":"21"`, 1)
			case "labels":
				changed = strings.Replace(raw, `"ctrldb":"example"`, `"ctrldb":"foreign"`, 1)
			case "attached":
				changed = strings.Replace(raw, `"status":"READY"`, `"status":"READY","users":["foreign"]`, 1)
			case "provider":
				changed = `{"secret":"SYNTHETIC_SECRET_VALUE"}`
				code = 1
			case "expired", "backward":
				calls := 0
				c.clock = func() time.Time {
					calls++
					if calls == 1 {
						return fixedClock()
					}
					if fault == "backward" {
						return fixedClock().Add(-time.Second)
					}
					return fixedClock().Add(time.Hour)
				}
			}
			if fault == "drift" {
				scriptResponseSequence(t, sdk, "compute_disks_describe_2001", raw, strings.Replace(raw, `"status":"READY"`, `"status":"CREATING"`, 1))
			} else {
				scriptResponse(t, sdk, "compute_disks_describe_2001", changed, code)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, err := c.ObserveProvisionedDisk(ctx, "operator@example.invalid", r, id)
			if fault != "none" {
				if err == nil || len(got.JSON()) != 0 {
					t.Fatal("invalid readback produced evidence")
				}
				if strings.Contains(err.Error(), "SYNTHETIC_SECRET_VALUE") {
					t.Fatal("provider output leaked")
				}
				if fault == "canceled" && len(commandLog(t, sdk)) != 0 {
					t.Fatal("canceled read dispatched")
				}
				return
			}
			if err != nil || !got.Matches("operator@example.invalid", r, id, fixedClock()) || got.Matches("operator@example.invalid", r, id, fixedClock().Add(time.Minute)) {
				t.Fatal("missing bound evidence", err)
			}
			other := id
			other.ID = "2999"
			if got.Matches("operator@example.invalid", r, other, fixedClock()) {
				t.Fatal("foreign identity matched")
			}
			data := got.JSON()
			data[0] = '!'
			if got.JSON()[0] == '!' {
				t.Fatal("mutable evidence")
			}
			// An identity read precedes the two numeric disk reads; per-call
			// identity confirmations of the official client are not counted.
			if log := providerCommandLog(t, sdk); len(log) == 0 || !strings.HasPrefix(log[0], "auth list") {
				t.Fatal("disk read before identity", log)
			}
			reads := providerReads(t, sdk)
			if len(reads) != 2 {
				t.Fatal("missing repeated read", reads)
			}
			for _, line := range reads {
				if !strings.Contains(line, "disks describe 2001") || !strings.Contains(line, "--zone=us-central1-a") || !strings.Contains(line, "--project=example-project") || !strings.Contains(line, "--account=operator@example.invalid") {
					t.Fatal("unbound read", line)
				}
			}
		})
	}
}
func TestProvisionedDiskRejectsMalformedReadback(t *testing.T) {
	r, id, raw := provisionedDiskFixture(t)
	_, body, err := provisionedDiskInputs("operator@example.invalid", r, id, fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(raw, `"id":`, `"ID":`, 1),
		strings.Replace(raw, `"id":"2001"`, `"id":"2001","id":"2001"`, 1),
		strings.Replace(raw, `"id":"2001"`, `"id":"2001","sourceSnapshot":"foreign"`, 1),
		strings.Replace(raw, `"id":"2001"`, `"id":"2001","diskEncryptionKey":{}`, 1),
		strings.Replace(raw, `"id":"2001"`, `"id":"2001","users":null`, 1), raw + "{}",
	} {
		if _, err := matchProvisionedDisk([]byte(bad), r, id, body); err == nil {
			t.Fatal("malformed readback accepted")
		}
	}
	r.ResourceID = "data-disk"
	r.ExpectedImage = nil
	body.SourceImage = ""
	r.Body, _ = json.Marshal(body)
	var disk provisionedDiskWire
	if json.Unmarshal([]byte(raw), &disk) != nil {
		t.Fatal("fixture")
	}
	disk.SourceImage = ""
	disk.SourceImageID = ""
	blank, _ := json.Marshal(disk)
	if _, err := matchProvisionedDisk(blank, r, id, body); err != nil {
		t.Fatal("blank disk rejected", err)
	}
	if _, err := matchProvisionedDisk([]byte(raw), r, id, body); err == nil {
		t.Fatal("seeded data disk accepted")
	}
}
func TestProvisionedDiskRejectsInvalidInputsWithoutDispatch(t *testing.T) {
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	r, id, _ := provisionedDiskFixture(t)
	for _, fault := range []string{"identity", "zone", "body", "image"} {
		copy := r
		identity := id
		switch fault {
		case "identity":
			identity.ID = "0"
		case "zone":
			copy.Zone = "--foreign"
		case "body":
			copy.Body = []byte(`{}`)
		case "image":
			copy.ExpectedImage = nil
		}
		if _, err := c.ObserveProvisionedDisk(context.Background(), "operator@example.invalid", copy, identity); err == nil {
			t.Fatal("invalid input accepted")
		}
	}
	if len(commandLog(t, sdk)) != 0 {
		t.Fatal("invalid inputs reached provider")
	}
}
