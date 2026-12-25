// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Explicit opt-in, read-only SDK boundary test. No destinations or provider IDs
// are recorded. It does not create channels or send verification/alert messages.
func TestLiveSDKMonitoringChannels(t *testing.T) {
	project := os.Getenv("CTRLDB_LIVE_MONITORING_PROJECT")
	if project == "" {
		t.Skip("live monitoring discovery not requested")
	}
	target := monitoringChannelsTarget{os.Getenv("CTRLDB_LIVE_MONITORING_ACCOUNT"), project, os.Getenv("CTRLDB_LIVE_MONITORING_PROJECT_NUMBER")}
	executable := os.Getenv("CTRLDB_VERIFY_SDK_PATH")
	evidence := os.Getenv("CTRLDB_LIVE_MONITORING_EVIDENCE")
	home, err := os.UserHomeDir()
	if err != nil || !target.valid() || executable == "" || evidence == "" {
		t.Fatal("explicit monitoring scope, SDK and private evidence path required")
	}
	sdkConfig := os.Getenv("CLOUDSDK_CONFIG")
	if sdkConfig == "" {
		sdkConfig = filepath.Join(home, ".config", "gcloud")
	}
	c, err := NewReadClient(ReadClientOptions{GcloudPath: executable, SearchPath: filepath.Dir(executable) + string(os.PathListSeparator) + os.Getenv("PATH"), Home: home, CloudSDKConfig: sdkConfig, Locale: "C.UTF-8", CommandTimeout: 30 * time.Second, EvidenceTTL: 2 * time.Minute, Clock: time.Now})
	if err != nil {
		t.Fatal("SDK reader rejected")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	got, err := c.observeMonitoringChannels(ctx, target)
	if err != nil || got.target != target || !time.Now().UTC().Before(got.validUntil) {
		t.Fatal("live channel inventory unverified", err)
	}
	types := map[string]int{}
	for _, channel := range got.channels {
		types[channel.kind]++
	}
	raw, err := json.MarshalIndent(struct {
		Schema           string
		Count            int
		Types            map[string]int
		ObservedAt       time.Time
		ReadOnly         bool
		DeliveryVerified bool
	}{"MonitoringChannelLiveShapeV1", len(got.channels), types, got.observedAt, true, false}, "", "  ")
	if err != nil || os.WriteFile(evidence, raw, 0600) != nil {
		t.Fatal("private sanitized evidence unavailable")
	}
	t.Log("two complete inventories matched under current account/project; no delivery, ownership or mutation claim")
}
