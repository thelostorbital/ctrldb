// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDiskGrowthNATCountsAllAllocationsAndRefusesDrift(t *testing.T) {
	dir, a, now := growthSourceFixture(t)
	source, err := readDiskGrowthSource(dir, a.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	target := growthOriginalRouterRecords(t, source)
	if _, err := source.originalRouter(); err != nil {
		t.Fatal(err)
	}
	addresses := growthSourceJSON(t, map[string]any{"result": []any{map[string]any{"natName": target.natName, "natIpInfoMappings": []any{map[string]string{"natIp": "203.0.113.11", "usage": "IN_USE", "mode": "AUTO"}, map[string]string{"natIp": "203.0.113.12", "usage": "UNUSED", "mode": "AUTO"}}}}})
	for _, fault := range []string{"none", "identity before", "identity after", "router error", "addresses error", "router replacement", "address drift", "foreign gateway", "duplicate address", "empty inventory", "expire", "clock reversal", "cancel before", "cancel during", "source changed"} {
		t.Run(fault, func(t *testing.T) {
			s := *source
			s.files = map[string][]byte{}
			for k, v := range source.files {
				s.files[k] = v
			}
			at := now
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "cancel before" {
				cancel()
			}
			identities, routers, ips := 0, 0, 0
			got, err := observeGrowthNAT(ctx, &s, func() time.Time { return at }, time.Minute, growthNATReads{
				identity: func(context.Context) (string, error) {
					identities++
					if fault == "identity before" || fault == "identity after" && identities == 2 {
						return "999", nil
					}
					return source.number, nil
				},
				router: func(_ context.Context, t growthRouterTarget) ([]byte, error) {
					routers++
					if t.submission.routerID != target.submission.routerID {
						return nil, errors.New("wrong target")
					}
					if fault == "router error" {
						return nil, errors.New("synthetic")
					}
					raw := t.router
					if fault == "router replacement" {
						raw = []byte(strings.Replace(string(raw), `"id":"4001"`, `"id":"4999"`, 1))
					}
					return raw, nil
				},
				addresses: func(context.Context, growthRouterTarget) ([]byte, error) {
					ips++
					raw := addresses
					if fault == "addresses error" {
						return nil, errors.New("synthetic")
					}
					if fault == "address drift" && ips == 2 {
						raw = []byte(strings.Replace(string(raw), "203.0.113.12", "203.0.113.13", 1))
					}
					if fault == "foreign gateway" {
						raw = []byte(strings.Replace(string(raw), target.natName, "foreign-nat", 1))
					}
					if fault == "duplicate address" {
						raw = []byte(strings.Replace(string(raw), "203.0.113.12", "203.0.113.11", 1))
					}
					if fault == "empty inventory" {
						raw = []byte(`{"result":[]}`)
					}
					if fault == "expire" {
						at = now.Add(time.Minute)
					}
					if fault == "clock reversal" {
						at = now.Add(-time.Nanosecond)
					}
					if fault == "cancel during" {
						cancel()
					}
					if fault == "source changed" {
						delete(s.files, "deployment-approval-"+a.Scope().OperationID+".json")
					}
					return raw, nil
				},
			})
			if fault != "none" {
				if err == nil || len(got.JSON()) != 0 {
					t.Fatal("unsafe inventory accepted", fault)
				}
				return
			}
			if err != nil || got.externalIPs != 2 || identities != 2 || routers != 2 || ips != 2 || !got.coveredBy(source, 2, now) {
				t.Fatal("complete NAT inventory", err, identities, routers, ips)
			}
			if got.coveredBy(source, 1, now) || got.coveredBy(source, 2, now.Add(time.Minute)) || got.coveredBy(source, 2, now.Add(-time.Nanosecond)) {
				t.Fatal("underestimated or stale inventory")
			}
			raw := got.JSON()
			raw[0] ^= 1
			if got.JSON()[0] != '{' {
				t.Fatal("receipt alias")
			}
		})
	}
}
