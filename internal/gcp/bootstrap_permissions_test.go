// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func TestBootstrapPermissionPortRejectsUnboundRequestsBeforeDiscovery(t *testing.T) {
	plan := storageFixturePlan(t)
	configuration := validHarnessConfiguration(t)
	// Uninitialized clients cannot issue a process: any accidental discovery
	// beyond admission would fail this test instead of contacting a provider.
	port, err := NewBootstrapPermissionPort(&ReadClient{}, &IAMClient{}, configuration, plan)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"", "foreign-step"} {
		if _, err := port.ProveStepPermissions(context.Background(), plan, step); err == nil {
			t.Fatal("unknown step admitted")
		}
	}
	if _, err := port.ProveStepPermissions(context.Background(), bootstrap.CompiledPlan{}, "t1-network"); err == nil {
		t.Fatal("foreign plan admitted")
	}
	if _, err := NewBootstrapPermissionPort(nil, &IAMClient{}, configuration, plan); err == nil {
		t.Fatal("missing reader admitted")
	}
	if _, err := NewBootstrapPermissionPort(&ReadClient{}, nil, configuration, plan); err == nil {
		t.Fatal("missing IAM client admitted")
	}
	if _, err := NewBootstrapPermissionPort(&ReadClient{}, &IAMClient{}, validHarnessConfiguration(t, "ctrldb-test-abcdef12-"), plan); err == nil {
		t.Fatal("foreign configuration admitted")
	}
}
