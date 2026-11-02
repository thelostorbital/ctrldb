// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// Deny policies remain in historical records and the public review vocabulary,
// but the active private teardown transport must not dispatch them.
func TestTeardownRetainedDenyPolicyNeverDispatches(t *testing.T) {
	for _, native := range []bool{false, true} {
		r, calls := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
		c, runtime, sdk := googleSnapshotClientFixture(t, r)
		if !native {
			c.googleIdentity = nil
		}
		if !runtime.matches(c.boundary) {
			t.Fatal("invalid runtime fixture")
		}
		before := len(commandLog(t, sdk))
		target := teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: "deny-policy", Name: "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F123456789/denypolicies/retained"}
		if target.validRead() {
			t.Fatal("retained policy admitted for read")
		}
		observation, err := c.teardownReader(context.Background(), runtime)(target)
		if err == nil || observation.Exists || len(observation.Resource) != 0 {
			t.Fatal("retained policy read accepted")
		}
		_, err = c.boundary.runSDKTeardownRead(context.Background(), c.identitySnapshotRequest(), runtime, target)
		var failure *processFailure
		if !errors.As(err, &failure) || failure.kind != processFailureInvalid {
			t.Fatal("read reached process dispatch", err)
		}
		target.Etag = `W/"opaque"`
		if target.validDelete() {
			t.Fatal("retained policy admitted for deletion")
		}
		raw, err := c.boundary.deleteTeardownResource(context.Background(), runtime, target)
		if !errors.As(err, &failure) || failure.kind != processFailureInvalid || len(raw) != 0 {
			t.Fatal("delete reached process dispatch", err)
		}
		if len(commandLog(t, sdk)) != before || *calls != [3]int{} {
			t.Fatal("retained policy caused SDK or native requests")
		}
	}
}

func TestTeardownRetainedDenyPolicyKeepsHistoricalInventory(t *testing.T) {
	directory, _ := writeTeardownRecords(t)
	records, err := readTeardownRecords(directory, tdOperation)
	if err != nil {
		t.Fatal(err)
	}
	resources, retained, err := readTeardownInventory(directory, tdOperation)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, record := range records {
		if record.Kind != "deny-policy" {
			continue
		}
		found++
		if record.ID != "uid-"+record.Step {
			t.Fatal("historical UID changed")
		}
		want := "deny-policy " + record.Name
		if !slices.ContainsFunc(retained, func(r provision.TeardownRetained) bool {
			return r.Name == want && strings.Contains(r.Reason, "deletion guard")
		}) {
			t.Fatal("protection retention lost")
		}
	}
	if found != 2 || slices.ContainsFunc(resources, func(r provision.TeardownResource) bool { return r.Kind == "deny-policy" }) {
		t.Fatal("protected policy selected for teardown")
	}
	if !slices.Contains(provision.TeardownKinds(), "deny-policy") {
		t.Fatal("historical review vocabulary changed")
	}
}
