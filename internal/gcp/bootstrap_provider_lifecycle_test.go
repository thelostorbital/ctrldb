// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"errors"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestBootstrapProviderLifecycleBuildsTheOnlySupportedDispatchOrder(t *testing.T) {
	t.Parallel()
	plan := storageFixturePlan(t)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	read, _ := testReadClient(t, "valid", 5*time.Second)
	read.clock, read.evidenceTTL = func() time.Time { return now }, 5*time.Minute
	network, _ := testNetworkClient(t)
	network.clock = func() time.Time { return now }
	iam := testIAMClient(t, newIAMSimulator(t))
	iam.clock = func() time.Time { return now }
	run, _ := testRunClientWithClock(t, func() time.Time { return now })
	storage, _ := testStorageClient(t)
	storage.clock = func() time.Time { return now }
	terminal := &lifecycleDelegate{}
	options := BootstrapProviderLifecycleOptions{
		Envelope: verifiedClaimEnvelope(t, plan), Configuration: validHarnessConfiguration(t),
		Read: read, Network: network, IAM: iam, Run: run, Storage: storage,
		ControlStore: control.NewMemoryControlStoreWithClock(func() time.Time { return now }),
		Terminal:     terminal, Clock: func() time.Time { return now },
	}

	provider, err := NewBootstrapProviderLifecycle(options)
	if err != nil {
		t.Fatal(err)
	}
	core, ok := provider.(*BootstrapLifecyclePort)
	if !ok {
		t.Fatalf("outer provider = %T", provider)
	}
	storageLayer, ok := core.delegate.(*BootstrapStorageLifecyclePort)
	if !ok {
		t.Fatalf("core delegate = %T", core.delegate)
	}
	wipeLayer, ok := storageLayer.delegate.(*BootstrapWipeLifecyclePort)
	if !ok {
		t.Fatalf("storage/wipe/terminal chain = %T -> %T", storageLayer.delegate, wipeLayer.delegate)
	}
	t8Layer, ok := wipeLayer.delegate.(*BootstrapT8LifecyclePort)
	if !ok || t8Layer.delegate != terminal {
		t.Fatalf("wipe/T8/terminal chain = %T -> %T", wipeLayer.delegate, t8Layer.delegate)
	}

	options.Terminal = nil
	if _, err := NewBootstrapProviderLifecycle(options); !errors.Is(err, ErrBootstrapProviderLifecycleRejected) {
		t.Fatalf("missing terminal error = %v", err)
	}
	options.Terminal = terminal
	options.Envelope = control.BootstrapEnvelopeV2{}
	if _, err := NewBootstrapProviderLifecycle(options); !errors.Is(err, ErrBootstrapProviderLifecycleRejected) {
		t.Fatalf("unsealed envelope error = %v", err)
	}
}
