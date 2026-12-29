// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRunSettlingRereadsOnlyFailedReads(t *testing.T) {
	c := &ReadClient{clock: time.Now}
	saved := identitySettleDelay
	identitySettleDelay = 10 * time.Millisecond
	t.Cleanup(func() { identitySettleDelay = saved })
	// Fails twice like a just-created account, then answers.
	calls := 0
	read := func(context.Context) ([]byte, error) {
		calls++
		if calls <= 2 {
			return nil, errors.New("NOT_FOUND")
		}
		return []byte("{}\n"), nil
	}
	raw, err := runSettlingRead(context.Background(), c, time.Now().Add(time.Minute), read)
	if err != nil || string(raw) != "{}\n" || calls != 3 {
		t.Fatal("settling read", err, string(raw), calls)
	}
	// A bound that leaves no room for another try stops after one read.
	calls = -10
	if _, err := runSettlingRead(context.Background(), c, time.Now().Add(identitySettleDelay/2), read); err == nil {
		t.Fatal("re-read past the bound")
	}
	if calls != -9 {
		t.Fatal("reads past the bound", calls+10)
	}
	// A received but invalid key document is final.
	calls = 0
	if _, err := runSettlingRead(context.Background(), c, time.Now().Add(time.Minute), func(context.Context) ([]byte, error) {
		calls++
		return nil, errGoogleIAMKeysSchema
	}); !errors.Is(err, errGoogleIAMKeysSchema) || calls != 1 {
		t.Fatal("schema rejection re-read", calls)
	}
}
