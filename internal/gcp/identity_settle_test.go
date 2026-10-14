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

func TestRunSettlingRereadsOnlyFailedReads(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "calls")
	// Fails twice like a just-created account, then answers.
	script := "#!/bin/sh\necho x >> '" + marker + "'\nif [ $(wc -l < '" + marker + "') -le 2 ]; then echo NOT_FOUND >&2; exit 1; fi\necho '{}'\n"
	if err := os.WriteFile(filepath.Join(bin, "gcloud"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	c, err := NewReadClient(ReadClientOptions{GcloudPath: filepath.Join(bin, "gcloud"), SearchPath: "/usr/bin:/bin", Home: dir, CloudSDKConfig: dir, Locale: "C.UTF-8", CommandTimeout: 10 * time.Second, EvidenceTTL: time.Minute, Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	saved := identitySettleDelay
	identitySettleDelay = 10 * time.Millisecond
	t.Cleanup(func() { identitySettleDelay = saved })
	raw, err := runSettling(context.Background(), c, time.Now().Add(time.Minute), "test", []string{"iam", "service-accounts", "describe", "1"})
	calls, _ := os.ReadFile(marker)
	if err != nil || string(raw) != "{}\n" || len(calls) != 6 {
		t.Fatal("settling read", err, string(raw), len(calls)/2)
	}
	// A bound that leaves no room for another try stops after one read.
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if _, err := runSettling(context.Background(), c, time.Now().Add(identitySettleDelay/2), "test", []string{"iam", "service-accounts", "describe", "2"}); err == nil {
		t.Fatal("re-read past the bound")
	}
	if calls, _ := os.ReadFile(marker); len(calls) != 2 {
		t.Fatal("reads past the bound", len(calls)/2)
	}
}

type fakeGrant bool

func (g fakeGrant) granted() bool { return bool(g) }

func TestSettleGrantRepeatsOnlyRefusalsInsideItsBound(t *testing.T) {
	calls := 0
	refusals := 2
	read := func() (fakeGrant, error) {
		calls++
		return fakeGrant(calls > refusals), nil
	}
	if got, err := settleGrant(context.Background(), time.Now, time.Now().Add(time.Minute), read); err != nil || !got.granted() || calls != 3 {
		t.Fatal("settled refusal", got, calls, err)
	}
	// A refusal that persists is returned as observed, after the bound count.
	calls, refusals = 0, 100
	if got, err := settleGrant(context.Background(), time.Now, time.Now().Add(time.Minute), read); err != nil || got.granted() || calls != permissionSettleAttempts {
		t.Fatal("persistent refusal", got, calls, err)
	}
	// No re-read past the bound.
	calls = 0
	if got, _ := settleGrant(context.Background(), time.Now, time.Now().Add(permissionSettleDelay/2), read); got.granted() || calls != 1 {
		t.Fatal("re-read past the bound", calls)
	}
	// A failed read is final.
	calls = 0
	if _, err := settleGrant(context.Background(), time.Now, time.Now().Add(time.Minute), func() (fakeGrant, error) { calls++; return false, errBackupDeny }); err == nil || calls != 1 {
		t.Fatal("failed read repeated", calls, err)
	}
}
