// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func diskImageFixture(t *testing.T, r Request) json.RawMessage {
	t.Helper()
	selector, err := BootImageRequest(r.Configuration, r.Account)
	if err != nil {
		t.Fatal(err)
	}
	// Same canonical field order as the provider observation; synthetic image.
	image := struct {
		ID           string              `json:"id"`
		Name         string              `json:"name"`
		SelfLink     string              `json:"selfLink"`
		Family       string              `json:"family"`
		Created      time.Time           `json:"creationTimestamp"`
		Status       string              `json:"status"`
		Architecture string              `json:"architecture"`
		Size         string              `json:"diskSizeGb"`
		Features     []map[string]string `json:"guestOsFeatures"`
	}{"12345", "example-image-v1", "https://www.googleapis.com/compute/v1/projects/" + selector.ImageProject + "/global/images/example-image-v1", selector.Family, r.Now.Add(-time.Hour), "READY", "X86_64", "10", []map[string]string{{"type": "UEFI_COMPATIBLE"}}}
	raw, err := json.Marshal(image)
	if err != nil {
		t.Fatal(err)
	}
	document, err := json.Marshal(struct {
		Schema   string          `json:"schema"`
		Project  string          `json:"imageProject"`
		Image    json.RawMessage `json:"image"`
		Observed time.Time       `json:"observedAt"`
		Until    time.Time       `json:"validUntil"`
	}{"BootImagePinV1", selector.ImageProject, raw, r.Now, r.Now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	return document
}
func TestDiskRequestsBindManifestAndExactImageExpectation(t *testing.T) {
	r, _ := requestFixture(t)
	r.BootImage = diskImageFixture(t, r)
	plan, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if err := json.Unmarshal(plan.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	if len(wire.DiskRequests) != 2 || wire.MutationReady {
		t.Fatal("missing separate disk requests or unexpected authority")
	}
	for i, request := range wire.DiskRequests {
		var body diskInsertBody
		if json.Unmarshal(request.Body, &body) != nil || request.Project != r.Configuration.Project() || request.Zone != r.Configuration.Zone() || !strings.HasPrefix(body.Type, "projects/"+request.Project+"/zones/"+request.Zone+"/diskTypes/") || len(body.Labels) == 0 {
			t.Fatal("disk scope missing")
		}
		if i == 0 && (body.Name != r.Configuration.Instance()+"-boot" || body.SourceImage == "" || request.ExpectedImage == nil || request.ExpectedImage.ID != "12345" || request.ExpectedImage.Source != body.SourceImage) {
			t.Fatal("boot image identity missing")
		}
		if i == 1 && (body.Name != r.Configuration.DataDisk() || body.SizeGb != "100" || body.SourceImage != "" || request.ExpectedImage != nil) {
			t.Fatal("data disk unexpectedly seeded or resized")
		}
	}
	if _, err := Parse(plan.JSON()); err != nil {
		t.Fatal("cannot inspect disk requests", err)
	}
	// An attacker rehashing a changed request cannot make it derived from manifest.
	wire.DiskRequests[1].Body = []byte(strings.Replace(string(wire.DiskRequests[1].Body), `"sizeGb":"100"`, `"sizeGb":"200"`, 1))
	wire.DocumentSHA256 = ""
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(raw)
	wire.DocumentSHA256 = hex.EncodeToString(hash[:])
	raw, err = json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(raw); err == nil {
		t.Fatal("rehashed foreign disk request accepted")
	}
}
func TestDiskRequestsRejectUnverifiedImageBeforeRendering(t *testing.T) {
	r, _ := requestFixture(t)
	image := diskImageFixture(t, r)
	for _, bad := range []json.RawMessage{nil, []byte(`{}`), []byte(strings.Replace(string(image), `"id":"12345"`, `"id":"012345"`, 1)), []byte(strings.Replace(string(image), `"diskSizeGb":"10"`, `"diskSizeGb":"999"`, 1))} {
		if requests, err := renderDiskRequests(r.Configuration, r.Account, bad, r.Now); err == nil || len(requests) != 0 {
			t.Fatal("invalid image rendered disk requests")
		}
	}
	if requests, err := renderDiskRequests(r.Configuration, r.Account, image, r.Now.Add(time.Minute)); err == nil || len(requests) != 0 {
		t.Fatal("expired image rendered disk requests")
	}
}
