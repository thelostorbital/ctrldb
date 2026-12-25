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

func TestLiveProjectBootMetadata(t *testing.T) {
	account := os.Getenv("CTRLDB_LIVE_BOOT_METADATA_ACCOUNT")
	if account == "" {
		t.Skip("live project boot metadata observation not requested")
	}
	project := os.Getenv("CTRLDB_LIVE_BOOT_METADATA_PROJECT")
	evidence := os.Getenv("CTRLDB_LIVE_BOOT_METADATA_EVIDENCE")
	executable := os.Getenv("CTRLDB_VERIFY_SDK_PATH")
	home, err := os.UserHomeDir()
	if err != nil || project == "" || evidence == "" || executable == "" {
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
	p, err := c.ObserveProjectBootMetadata(ctx, account, project)
	if err != nil || !p.FreshFor(account, project, time.Now().UTC()) {
		t.Fatal("live metadata observation failed", err)
	}
	data, err := json.Marshal(struct {
		Schema     string    `json:"schema"`
		Project    string    `json:"project"`
		SHA256     string    `json:"sha256"`
		ObservedAt time.Time `json:"observedAt"`
		ValidUntil time.Time `json:"validUntil"`
	}{"ProjectBootMetadataEvidenceV1", project, p.SHA256(), p.observedAt, p.validUntil})
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(evidence, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	n, writeErr := f.Write(data)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || n != len(data) || syncErr != nil || closeErr != nil {
		t.Fatal("metadata evidence durability failed")
	}
	t.Log("repeated project metadata key/fingerprint checks passed; no metadata values requested, no mutation or VM creation authority")
}
