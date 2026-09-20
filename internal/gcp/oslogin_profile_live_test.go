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

// Explicitly opted-in read-only test. Never imports/deletes SSH keys, provisions
// POSIX accounts, signs certificates, opens tunnels, or modifies cloud settings.
func TestLiveOSLoginProfileReadOnly(t *testing.T) {
	if os.Getenv("CTRLDB_LIVE_OSLOGIN") != "read-only" {
		t.Skip("requires explicit read-only live opt-in")
	}
	account, project, sdk := os.Getenv("CTRLDB_LIVE_OSLOGIN_ACCOUNT"), os.Getenv("CTRLDB_LIVE_OSLOGIN_PROJECT"), os.Getenv("CTRLDB_LIVE_OSLOGIN_GCLOUD")
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal("home unavailable")
	}
	if account == "" || project == "" || !filepath.IsAbs(sdk) {
		t.Fatal("explicit account, project and SDK required")
	}
	client, err := NewReadClient(ReadClientOptions{GcloudPath: sdk, SearchPath: filepath.Dir(sdk) + ":/usr/bin:/bin", Home: home, CloudSDKConfig: filepath.Join(home, ".config", "gcloud"), Locale: "C.UTF-8", CommandTimeout: 30 * time.Second, EvidenceTTL: time.Minute, Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	profile, err := client.ObserveOSLoginProfile(ctx, account, project)
	if err != nil {
		t.Fatal(err)
	}
	if profile.Username() == "" || profile.UID() == 0 || profile.GID() == 0 || !profile.FreshFor(account, project, time.Now().UTC()) {
		t.Fatal("profile incomplete or stale")
	}
	t.Log("read-only OS Login identity verified; no SSH credential or login authority issued")
}
