// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const bootImageFixture = `{"id":"12345","name":"example-image-v1","selfLink":"https://www.googleapis.com/compute/v1/projects/example-images/global/images/example-image-v1","family":"example-family","creationTimestamp":"2025-01-01T00:00:00Z","status":"READY","architecture":"X86_64","diskSizeGb":"10","guestOsFeatures":[{"type":"UEFI_COMPATIBLE"}]}`

func bootImageTestClient(t *testing.T) (*ReadClient, string, BootImageRequest) {
	t.Helper()
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, "compute_images_describe-from-family_example-family", bootImageFixture, 0)
	scriptResponse(t, sdk, "compute_images_describe_12345", bootImageFixture, 0)
	return c, sdk, BootImageRequest{Account: "operator@example.invalid", Project: "example-project", ImageProject: "example-images", Family: "example-family", BootDiskGiB: 20}
}
func TestBootImagePinsNumericIdentityAndDetectsFamilyDrift(t *testing.T) {
	c, sdk, r := bootImageTestClient(t)
	pin, err := c.ObserveBootImage(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if pin.ID() != "12345" || !pin.FreshFor(r, fixedClock()) || pin.FreshFor(r, fixedClock().Add(c.evidenceTTL)) {
		t.Fatal("image pin missing or stale")
	}
	original := pin.JSON()
	changed := pin.JSON()
	changed[0] = '!'
	if string(original) != string(pin.JSON()) {
		t.Fatal("mutable image pin")
	}
	// One family read and the numeric rereads, all scoped to the image project
	// through the selected credentials.
	images := 0
	for _, request := range c.googleIdentity.base.(*gcloudEmulation).sent() {
		if !strings.Contains(request.URL.Path, "/global/images/") {
			continue
		}
		images++
		if request.Method != http.MethodGet || !strings.HasPrefix(request.URL.Path, "/compute/v1/projects/example-images/") || request.Header.Get("Authorization") == "" {
			t.Fatal("unbound image read", request.Method, request.URL.Path)
		}
	}
	if images != 3 {
		t.Fatal("missing image rereads", images)
	}
	scriptResponseSequence(t, sdk, "compute_images_describe-from-family_example-family", bootImageFixture, strings.Replace(bootImageFixture, `"id":"12345"`, `"id":"12346"`, 1))
	if _, err := c.ObserveBootImage(context.Background(), r); err == nil {
		t.Fatal("family advance accepted")
	}
}
func TestBootImageRejectsUnsafeOrAmbiguousProviderData(t *testing.T) {
	_, _, r := bootImageTestClient(t)
	for _, raw := range []string{
		strings.Replace(bootImageFixture, `"id":`, `"ID":`, 1),
		strings.Replace(bootImageFixture, `"id":"12345"`, `"id":"12345","id":"12345"`, 1),
		strings.Replace(bootImageFixture, `"status":"READY"`, `"status":"PENDING"`, 1),
		strings.Replace(bootImageFixture, "X86_64", "ARM64", 1),
		strings.Replace(bootImageFixture, `"diskSizeGb":"10"`, `"diskSizeGb":"30"`, 1),
		strings.Replace(bootImageFixture, `"diskSizeGb":"10"`, `"diskSizeGb":"010"`, 1),
		strings.Replace(bootImageFixture, "example-images/global", "foreign-images/global", 1),
		strings.Replace(bootImageFixture, "UEFI_COMPATIBLE", "GVNIC", 1),
		strings.Replace(bootImageFixture, `"type":`, `"Type":`, 1),
		strings.Replace(bootImageFixture, `"id":"12345"`, `"deprecated":{"state":"DEPRECATED"},"id":"12345"`, 1),
		strings.Replace(bootImageFixture, `"id":"12345"`, `"deprecated":null,"id":"12345"`, 1),
		bootImageFixture + "{}",
	} {
		if _, err := parseBootImage([]byte(raw), r, fixedClock()); err == nil {
			t.Fatal("unsafe image accepted")
		}
	}
}
func TestBootImageRefusesInvalidRequestWithoutProviderCall(t *testing.T) {
	c, sdk, r := bootImageTestClient(t)
	r.Family = "--image-family=foreign"
	if _, err := c.ObserveBootImage(context.Background(), r); err == nil {
		t.Fatal("unsafe selector")
	}
	if len(commandLog(t, sdk)) != 0 {
		t.Fatal("invalid request reached provider")
	}
}

func TestBootImageRejectsProviderFailureExpiryAndCancellation(t *testing.T) {
	for _, fault := range []string{"numeric replacement", "provider refusal", "expiry", "backward clock", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, r := bootImageTestClient(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "numeric replacement":
				scriptResponse(t, sdk, "compute_images_describe_12345", strings.Replace(bootImageFixture, `"id":"12345"`, `"id":"12346"`, 1), 0)
			case "provider refusal":
				scriptResponse(t, sdk, "compute_images_describe_12345", `{"error":"SYNTHETIC_SECRET_VALUE"}`, 1)
			case "canceled":
				cancel()
			case "expiry", "backward clock":
				calls := 0
				c.clock = func() time.Time {
					calls++
					if calls == 1 {
						return fixedClock()
					}
					if fault == "expiry" {
						return fixedClock().Add(time.Hour)
					}
					return fixedClock().Add(-time.Second)
				}
			}
			pin, err := c.ObserveBootImage(ctx, r)
			if err == nil || pin.FreshFor(r, fixedClock()) || len(pin.JSON()) != 0 {
				t.Fatal("failed observation yielded usable pin")
			}
			if strings.Contains(err.Error(), "SYNTHETIC_SECRET_VALUE") {
				t.Fatal("raw provider output leaked")
			}
			if fault == "canceled" && len(commandLog(t, sdk)) != 0 {
				t.Fatal("canceled read dispatched")
			}
		})
	}
}
