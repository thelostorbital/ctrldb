// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func topologyKeysReader(t *testing.T, kind string, pages []string) (func(context.Context) ([]byte, error), *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	target := googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}
	switch kind {
	case "region":
		calls := regionPagesFixture(t, r, pages, nil)
		return func(ctx context.Context) ([]byte, error) { return r.regions(ctx, target) }, calls
	case "zone":
		calls := zonePagesFixture(t, r, pages, nil)
		return func(ctx context.Context) ([]byte, error) { return r.zones(ctx, target) }, calls
	case "machine":
		calls := machinePagesFixture(t, r, pages, nil)
		return func(ctx context.Context) ([]byte, error) { return r.machineTypes(ctx, target, "us-central1-a") }, calls
	default:
		t.Fatal("unknown fixture")
		return nil, nil
	}
}

func topologyKeyItems() map[string]string {
	return map[string]string{
		"region":  googleRegionItem("us-central1", "UP"),
		"zone":    googleZoneItem("us-central1-a", "UP"),
		"machine": googleMachineItem("e2-standard-2"),
	}
}

func TestGoogleTopologyRejectsCaseAliases(t *testing.T) {
	for kind, item := range topologyKeyItems() {
		cases := map[string][]string{
			"hidden items":        {`{"Items":[` + item + `]}`},
			"hidden continuation": {`{"items":[` + item + `],"NextPageToken":"hidden"}`},
			"warning alias":       {`{"Warning":{"code":"NO_RESULTS_ON_PAGE"}}`},
			"warning code alias":  {`{"warning":{"Code":"NO_RESULTS_ON_PAGE"}}`},
			"conflicting warning": {`{"warning":{"code":"UNREACHABLE"},"Warning":{"code":"NO_RESULTS_ON_PAGE"}}`},
			"late hidden items":   {`{"items":[` + item + `],"nextPageToken":"next"}`, `{"Items":[]}`},
			"hidden deprecation":  {`{"items":[` + strings.TrimSuffix(item, "}") + `,"Deprecated":{"state":"DEPRECATED"}}]}`},
			"conflicting state":   {`{"items":[` + strings.TrimSuffix(item, "}") + `,"deprecated":{"state":"ACTIVE","State":"DEPRECATED"}}]}`},
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(item), &fields); err != nil {
			t.Fatal(err)
		}
		for key, value := range fields {
			alias := strings.ToUpper(key[:1]) + key[1:]
			cases["row field "+key] = []string{`{"items":[` + strings.TrimSuffix(item, "}") + `,"` + alias + `":` + string(value) + `}]}`}
		}
		for name, pages := range cases {
			t.Run(kind+"/"+name, func(t *testing.T) {
				read, calls := topologyKeysReader(t, kind, pages)
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				raw, err := read(ctx)
				if err == nil || len(raw) != 0 || *calls != len(pages) {
					t.Fatalf("aliased topology evidence accepted: bytes=%d err=%v calls=%d", len(raw), err, *calls)
				}
			})
		}
	}
}

func TestGoogleTopologyPreservesNullDeprecation(t *testing.T) {
	for kind, item := range topologyKeyItems() {
		t.Run(kind, func(t *testing.T) {
			var expected []byte
			for pass, row := range []string{item, strings.TrimSuffix(item, "}") + `,"deprecated":null}`} {
				read, calls := topologyKeysReader(t, kind, []string{`{"items":[` + row + `]}`})
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				raw, err := read(ctx)
				cancel()
				if err != nil || *calls != 1 {
					t.Fatal("canonical optional deprecation rejected", err)
				}
				if pass == 0 {
					expected = raw
				} else if !bytes.Equal(expected, raw) {
					t.Fatal("null deprecation changed canonical evidence")
				}
			}
		})
	}
}
