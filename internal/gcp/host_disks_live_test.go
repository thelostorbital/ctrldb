// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// Explicit read-only opt-in. The private target file must contain independently
// discovered instance/disk numeric IDs, creation times, names and guest devices.
// This probe neither adopts resources nor authorizes any host/provider mutation.
func TestLiveHostDiskBinding(t *testing.T) {
	path := os.Getenv("CTRLDB_LIVE_HOST_DISK_TARGET")
	if path == "" {
		t.Skip("live host disk verification not requested")
	}
	raw, err := os.ReadFile(path)
	var target HostDiskTarget
	if err != nil || len(raw) > 16384 || decodeNetworkProviderJSON(raw, &target) != nil {
		t.Fatal("explicit private host disk target unavailable")
	}
	credentials := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if credentials == "" {
		t.Fatal("explicit Go credentials required")
	}
	executable := os.Getenv("CTRLDB_VERIFY_SDK_PATH")
	home, err := os.UserHomeDir()
	if err != nil || executable == "" {
		t.Fatal("explicit SDK and home required")
	}
	sdk := os.Getenv("CLOUDSDK_CONFIG")
	if sdk == "" {
		sdk = filepath.Join(home, ".config", "gcloud")
	}
	c, err := NewReadClient(ReadClientOptions{GoogleCredentialsFile: credentials, GcloudPath: executable, SearchPath: filepath.Dir(executable) + string(os.PathListSeparator) + os.Getenv("PATH"), Home: home, CloudSDKConfig: sdk, Locale: "C.UTF-8", CommandTimeout: 30 * time.Second, EvidenceTTL: time.Minute, Clock: time.Now})
	if err != nil {
		t.Fatal("read client unavailable", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	b, err := c.ObserveHostDisks(ctx, target)
	if err != nil {
		t.Fatal("live host disk observation failed", err)
	}
	now := time.Now().UTC()
	request := hostoperation.Request{Project: target.Project, Zone: target.Zone, InstanceID: target.Instance.ID, BootDevice: target.Boot.Device, DataDevice: target.Data.Device, ExpiresAt: now.Add(time.Minute)}
	if !b.MatchesHost(request, now) {
		t.Fatal("live observation did not bind the selected host")
	}
	t.Log("verified repeated numeric-ID instance/disk reads, creation times and bidirectional SCSI attachments; no mutations")
	// A contradictory expected incarnation must fail even if the named disk exists.
	target.Data.ID = "1"
	if bad, err := c.ObserveHostDisks(ctx, target); err == nil || !bad.ObservedAt().IsZero() {
		t.Fatal("wrong disk incarnation admitted or fell back to name")
	}
	t.Log("wrong expected disk ID refused; no name fallback or cleanup authority")
}
