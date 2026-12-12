// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"errors"
	"testing"
	"time"
)

func TestDependencyChecksReuseVerifiedObservationsUntilARelevantMutation(t *testing.T) {
	now := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	c := &ReadClient{clock: func() time.Time { return now }, evidenceTTL: 5 * time.Minute}
	p := &approvedPrivateNetwork{owner: &approvedDeploymentOwnership{store: &deploymentLockStore{read: c}}}
	reads := 0
	fail := false
	read := func() ([]byte, error) {
		reads++
		if fail {
			return nil, errors.New("synthetic read failure")
		}
		return []byte{byte(reads)}, nil
	}
	first, err := p.reuseCheck("address", computeKinds, read)
	if err != nil || reads != 1 {
		t.Fatal(err)
	}
	now = now.Add(4 * time.Minute)
	if again, err := p.reuseCheck("address", computeKinds, read); err != nil || reads != 1 || again[0] != first[0] {
		t.Fatal("recent check not reused", reads)
	}
	if _, err := p.reuseCheck("router", computeKinds, read); err != nil || reads != 2 {
		t.Fatal("another dependency reused a different check")
	}
	// A mutation of an unrelated kind keeps the check; one it depends on
	// invalidates it.
	noteProviderMutation("monitoring")
	if again, err := p.reuseCheck("address", computeKinds, read); err != nil || reads != 2 || again[0] != first[0] {
		t.Fatal("check dropped by an unrelated mutation", reads)
	}
	noteProviderMutation("instance")
	if after, err := p.reuseCheck("address", computeKinds, read); err != nil || reads != 3 || after[0] == first[0] {
		t.Fatal("check reused across a provider mutation", reads)
	}
	// Within one apply, time alone does not expire a check: this run's own
	// relevant mutations do (owner decision 2026-10-13).
	now = now.Add(time.Hour)
	if _, err := p.reuseCheck("address", computeKinds, read); err != nil || reads != 3 {
		t.Fatal("check re-read without a relevant mutation", reads)
	}
	noteProviderMutation("lock")
	if _, err := p.reuseCheck("address", computeKinds, read); err != nil || reads != 3 {
		t.Fatal("a lock renewal invalidated a dependency check", reads)
	}
	noteProviderMutation("address")
	if _, err := p.reuseCheck("address", computeKinds, read); err != nil || reads != 4 {
		t.Fatal("check reused across a relevant mutation", reads)
	}
	// A failed check is never stored, and it drops any earlier one.
	fail = true
	noteProviderMutation("all")
	if _, err := p.reuseCheck("address", computeKinds, read); err == nil || reads != 5 {
		t.Fatal("failed check accepted")
	}
	fail = false
	if _, err := p.reuseCheck("address", computeKinds, read); err != nil || reads != 6 {
		t.Fatal("failed check was cached", reads)
	}
	// A clock behind the stored check never reuses it.
	now = now.Add(-time.Minute)
	if _, err := p.reuseCheck("address", computeKinds, read); err != nil || reads != 7 {
		t.Fatal("check reused under a rolled-back clock", reads)
	}
}
