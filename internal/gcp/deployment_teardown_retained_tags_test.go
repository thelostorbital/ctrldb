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

func TestTeardownRetainedTagsNeverDispatch(t *testing.T) {
	targets := []teardownTarget{
		{Kind: "tag-key", Name: "tagKeys/111"},
		{Kind: "tag-value", Name: "tagValues/222"},
		{Kind: "tag-binding", Name: "tagBindings/%2F%2Fstorage.googleapis.com%2Fprojects%2F_%2Fbuckets%2Fretained/tagValues/222", Parent: "//storage.googleapis.com/projects/_/buckets/retained", Location: "asia-south1"},
	}
	for _, native := range []bool{false, true} {
		for _, target := range targets {
			r, calls := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			if !native {
				c.googleIdentity = nil
			}
			if !runtime.matches(c.boundary) {
				t.Fatal("invalid runtime fixture")
			}
			before := len(commandLog(t, sdk))
			target.Account, target.Project = "operator@example.com", "example-project"
			if target.validRead() {
				t.Fatal("retained tag admitted for read", target.Kind)
			}
			observation, err := c.teardownReader(context.Background(), runtime)(target)
			if err == nil || observation.Exists || len(observation.Resource) != 0 {
				t.Fatal("retained tag read accepted", target.Kind)
			}
			_, err = c.boundary.runSDKTeardownRead(context.Background(), c.identitySnapshotRequest(), runtime, target)
			var failure *processFailure
			if !errors.As(err, &failure) || failure.kind != processFailureInvalid {
				t.Fatal("read reached process dispatch", target.Kind, err)
			}
			if target.Kind != "tag-binding" {
				target.Etag = "opaque"
			}
			if target.validDelete() {
				t.Fatal("retained tag admitted for deletion", target.Kind)
			}
			raw, err := c.boundary.deleteTeardownResource(context.Background(), runtime, target)
			if !errors.As(err, &failure) || failure.kind != processFailureInvalid || len(raw) != 0 {
				t.Fatal("delete reached process dispatch", target.Kind, err)
			}
			if len(commandLog(t, sdk)) != before || *calls != [3]int{} {
				t.Fatal("retained tag caused SDK or native requests", target.Kind)
			}
		}
	}
}

func TestTeardownRetainedTagsKeepHistoricalInventory(t *testing.T) {
	directory, _ := writeTeardownRecords(t)
	records, err := readTeardownRecords(directory, tdOperation)
	if err != nil {
		t.Fatal(err)
	}
	resources, retained, err := readTeardownInventory(directory, tdOperation)
	if err != nil {
		t.Fatal(err)
	}
	for kind, wantCount := range map[string]int{"tag-binding": 2, "tag-key": 1, "tag-value": 2} {
		found := 0
		for _, record := range records {
			if record.Kind != kind {
				continue
			}
			found++
			if record.ID == "" || record.Name == "" {
				t.Fatal("historical tag identity lost")
			}
			want := kind + " " + record.Name
			if !slices.ContainsFunc(retained, func(r provision.TeardownRetained) bool {
				return r.Name == want && strings.Contains(r.Reason, "deletion guard")
			}) {
				t.Fatal("tag protection retention lost", kind)
			}
		}
		if found != wantCount || slices.ContainsFunc(resources, func(r provision.TeardownResource) bool { return r.Kind == kind }) {
			t.Fatal("protected tag selected for teardown", kind)
		}
		if !slices.Contains(provision.TeardownKinds(), kind) {
			t.Fatal("historical review vocabulary changed", kind)
		}
	}
}
