// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func publicBootSourceClient(t *testing.T) (*ReadClient, string, BootImageRequest, string) {
	t.Helper()
	c, sdk, r := bootImageTestClient(t)
	r.ImageProject = "ubuntu-os-cloud"
	r.Family = "ubuntu-2204-lts"
	fixture := strings.ReplaceAll(strings.ReplaceAll(bootImageFixture, "example-images", "ubuntu-os-cloud"), "example-family", "ubuntu-2204-lts")
	scriptResponse(t, sdk, "compute_images_describe-from-family_ubuntu-2204-lts", fixture, 0)
	scriptResponse(t, sdk, "compute_images_describe_12345", fixture, 0)
	scriptResponse(t, sdk, trustedImagesCommand, trustedImagesAllow, 0)
	return c, sdk, r, fixture
}
func TestPublicBootSourceCombinesExactImageAndDestinationPolicy(t *testing.T) {
	c, sdk, r, _ := publicBootSourceClient(t)
	p, err := c.ObservePublicBootSource(context.Background(), r)
	if err != nil || !p.FreshFor(r, fixedClock()) || p.Pin().ID() != "12345" {
		t.Fatal("source unavailable", err)
	}
	other := r
	other.Project = "other-project"
	if p.FreshFor(other, fixedClock()) || p.FreshFor(r, p.validUntil) || p.FreshFor(r, fixedClock().Add(-time.Second)) {
		t.Fatal("scope or time substitution")
	}
	original := string(p.JSON())
	p.JSON()[0] = '!'
	if string(p.JSON()) != original {
		t.Fatal("mutable evidence")
	}
	calls := providerCommandLog(t, sdk)
	if len(calls) != 14 {
		t.Fatal("missing combined reads", len(calls))
	}
	if !strings.Contains(calls[len(calls)-1], "compute images describe 12345") || !strings.Contains(calls[len(calls)-1], "--project=ubuntu-os-cloud") {
		t.Fatal("final original-image read missing")
	}
	for _, line := range calls {
		if strings.Contains(line, "test-iam-permissions") || strings.Contains(line, "get-iam-policy") || strings.Contains(line, " create ") {
			t.Fatal("unexpected authority fallback", line)
		}
	}
}
func TestPublicBootSourceRefusesForeignProfilesBeforeProviderAccess(t *testing.T) {
	for _, change := range []func(*BootImageRequest){func(r *BootImageRequest) { r.ImageProject = "example-images" }, func(r *BootImageRequest) { r.Family = "ubuntu-2404-lts-amd64" }, func(r *BootImageRequest) { r.ImageProject = "ubuntu-os-cloud-copy" }} {
		c, sdk, r, _ := publicBootSourceClient(t)
		change(&r)
		p, err := c.ObservePublicBootSource(context.Background(), r)
		if err == nil || len(p.JSON()) != 0 || len(commandLog(t, sdk)) != 0 {
			t.Fatal("unsupported public profile reached provider")
		}
	}
}
func TestPublicBootSourceRefusesPolicyDenialAndImageReplacement(t *testing.T) {
	for _, fault := range []string{"denied", "missing policy", "replacement", "deprecation", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, r, fixture := publicBootSourceClient(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "denied":
				scriptResponse(t, sdk, trustedImagesCommand, strings.Replace(trustedImagesAllow, "ALLOW", "DENY", 1), 0)
			case "missing policy":
				scriptResponse(t, sdk, trustedImagesCommand, `{}`, 0)
			case "replacement":
				scriptResponseSequence(t, sdk, "compute_images_describe_12345", fixture, strings.Replace(fixture, `"id":"12345"`, `"id":"12346"`, 1))
			case "deprecation":
				scriptResponseSequence(t, sdk, "compute_images_describe_12345", fixture, strings.Replace(fixture, `"status":"READY"`, `"status":"READY","deprecated":{"state":"DEPRECATED"}`, 1))
			case "canceled":
				cancel()
			}
			p, err := c.ObservePublicBootSource(ctx, r)
			if err == nil || len(p.JSON()) != 0 || p.FreshFor(r, fixedClock()) {
				t.Fatal("unsafe source yielded evidence")
			}
		})
	}
}
