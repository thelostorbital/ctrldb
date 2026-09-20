// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Read-only opt-in: no image/disk creation or deployment authorization.
func TestLiveBootImagePin(t *testing.T) {
	account := os.Getenv("CTRLDB_LIVE_IMAGE_ACCOUNT")
	if account == "" {
		t.Skip("live boot image observation not requested")
	}
	project := os.Getenv("CTRLDB_LIVE_IMAGE_PROJECT")
	imageProject := os.Getenv("CTRLDB_LIVE_IMAGE_SOURCE_PROJECT")
	family := os.Getenv("CTRLDB_LIVE_IMAGE_FAMILY")
	executable := os.Getenv("CTRLDB_VERIFY_SDK_PATH")
	evidence := os.Getenv("CTRLDB_LIVE_IMAGE_EVIDENCE")
	home, err := os.UserHomeDir()
	if err != nil || project == "" || imageProject == "" || family == "" || executable == "" || evidence == "" {
		t.Fatal("explicit live inputs required")
	}
	sdk := os.Getenv("CLOUDSDK_CONFIG")
	if sdk == "" {
		sdk = filepath.Join(home, ".config", "gcloud")
	}
	c, err := NewReadClient(ReadClientOptions{GcloudPath: executable, SearchPath: filepath.Dir(executable) + string(os.PathListSeparator) + os.Getenv("PATH"), Home: home, CloudSDKConfig: sdk, Locale: "C.UTF-8", CommandTimeout: 30 * time.Second, EvidenceTTL: time.Minute, Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	request := BootImageRequest{Account: account, Project: project, ImageProject: imageProject, Family: family, BootDiskGiB: 20}
	pin, err := c.ObserveBootImage(ctx, request)
	if err != nil || !pin.FreshFor(request, time.Now().UTC()) {
		t.Fatal("live image pin failed", err)
	}
	file, err := os.OpenFile(evidence, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	data := pin.JSON()
	n, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || n != len(data) || syncErr != nil || closeErr != nil {
		t.Fatal("evidence write incomplete")
	}
	t.Log("verified family resolution, numeric incarnation readback and unchanged family; no mutation or runtime-support assertion")
}
