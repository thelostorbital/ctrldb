// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"os"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func TestStorageObservationRefusesAbsentOriginalProcessAndManifest(t *testing.T) {
	for _, s := range []*StartedPBM{nil, {}, {authority: &pbmServiceAuthority{job: &engineJob{}}}} {
		got, err := s.ObserveStorage(context.Background(), host.PBMStorageConfiguration{})
		if err == nil || got != (hostmongo.PBMStorageSnapshot{}) {
			t.Fatal("missing original operation accepted")
		}
	}
	a, creation := pbmReceiptFixture(t)
	a.job = &engineJob{}
	a.running = &hostdocker.ServiceRunningReceipt{Creation: creation}
	s := &StartedPBM{inputs: a.inputs, authority: a}
	c := a.inputs.inputs.claim
	before, err := os.ReadDir(c.root.Name())
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.ObserveStorage(context.Background(), host.PBMStorageConfiguration{})
	if err == nil || got != (hostmongo.PBMStorageSnapshot{}) {
		t.Fatal("absent manifest or heartbeat admitted")
	}
	after, err := os.ReadDir(c.root.Name())
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != len(after) || c.active != "mdb-pbm-init" {
		t.Fatal("read refusal altered operation records or released claim")
	}
}
