// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func bucketNameTargetFixture() bucketNameInventoryTarget {
	return bucketNameInventoryTarget{"operator@example.invalid", "example-project", "123456789", "example-audit"}
}

const bucketNameEmptyFixture = `{"schema":"BucketNameInventoryV1","account":"operator@example.invalid","project":"example-project","projectNumber":"123456789","name":"example-audit","live":[],"softDeleted":[]}`

func TestBucketNameAbsenceRejectsIncompleteOrOccupiedInventory(t *testing.T) {
	if err := parseBucketNameAbsence([]byte(bucketNameEmptyFixture), bucketNameTargetFixture()); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`null`, `{}`, bucketNameEmptyFixture + `{}`,
		strings.Replace(bucketNameEmptyFixture, `"live":[]`, `"live":null`, 1),
		strings.Replace(bucketNameEmptyFixture, `"live":[]`, `"live":[{}]`, 1),
		strings.Replace(bucketNameEmptyFixture, `"softDeleted":[]`, `"softDeleted":[{}]`, 1),
		strings.Replace(bucketNameEmptyFixture, `"softDeleted":[]`, `"softDeleted":null`, 1),
		strings.Replace(bucketNameEmptyFixture, `"live":[]`, `"Live":[]`, 1),
		strings.Replace(bucketNameEmptyFixture, `"live":[]`, `"live":[],"live":[]`, 1),
		strings.Replace(bucketNameEmptyFixture, "example-project", "other-project", 1),
		strings.Replace(bucketNameEmptyFixture, "example-audit", "other-bucket", 1),
		strings.Replace(bucketNameEmptyFixture, "123456789", "987654321", 1),
	} {
		if parseBucketNameAbsence([]byte(bad), bucketNameTargetFixture()) == nil {
			t.Fatal("unsafe absence accepted", bad)
		}
	}
}

func TestBucketNameAbsenceObservation(t *testing.T) {
	for _, fault := range []string{"success", "occupied", "soft occupied", "warning", "failure", "drift", "expires", "rollback", "canceled", "identity drift"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, _, _ := publicBootSourceClient(t)
			c.evidenceTTL = 30 * time.Second
			raw := bucketNameEmptyFixture
			if fault == "occupied" {
				raw = strings.Replace(raw, `"live":[]`, `"live":[{}]`, 1)
			}
			if fault == "soft occupied" {
				raw = strings.Replace(raw, `"softDeleted":[]`, `"softDeleted":[{}]`, 1)
			}
			python := filepath.Join(t.TempDir(), "python")
			body := "#!/bin/sh\nprintf '%s' '" + raw + "'\n"
			switch fault {
			case "warning":
				body += "printf 'SYNTHETIC_SECRET' >&2\n"
			case "failure":
				body += "exit 1\n"
			case "drift":
				body = "#!/bin/sh\nif [ -f \"$CLOUDSDK_CONFIG/inventory-once\" ]; then printf '{}'; else touch \"$CLOUDSDK_CONFIG/inventory-once\"; printf '%s' '" + raw + "'; fi\n"
			case "identity drift":
				scriptResponseSequence(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`, `{"projectId":"example-project","projectNumber":"987654321","lifecycleState":"ACTIVE"}`)
			}
			if err := os.WriteFile(python, []byte(body), 0700); err != nil {
				t.Fatal(err)
			}
			info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "version": "560.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
			scriptResponse(t, sdk, "info", string(info), 0)
			if fault == "expires" || fault == "rollback" {
				n := 0
				c.clock = func() time.Time {
					n++
					if n > 1 {
						if fault == "rollback" {
							return fixedClock().Add(-time.Second)
						}
						return fixedClock().Add(time.Minute)
					}
					return fixedClock()
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			o, err := c.observeBucketNameAbsence(ctx, bucketNameTargetFixture())
			if fault == "success" {
				if err != nil || !o.freshFor(bucketNameTargetFixture(), fixedClock()) {
					t.Fatal("missing absence", err)
				}
				if o.freshFor(bucketNameTargetFixture(), o.validUntil) || o.freshFor(bucketNameInventoryTarget{}, fixedClock()) || o.freshFor(bucketNameTargetFixture(), fixedClock().Add(-time.Second)) {
					t.Fatal("unbound evidence")
				}
				b := o.JSON()
				b[0] = '!'
				if !json.Valid(o.JSON()) {
					t.Fatal("aliased evidence")
				}
			} else if err == nil || len(o.JSON()) != 0 {
				t.Fatal("unsafe observation admitted")
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("provider stderr leaked")
			}
		})
	}
}

func TestBucketNameInventoryBridgeRefusesInvalidScopeAndRuntime(t *testing.T) {
	c, runtime, request := pricingBridgeFixture(t, "printf '%s' '{}'\n")
	target := bucketNameTargetFixture()
	if _, err := c.boundary.runSDKBucketNameInventory(context.Background(), request, runtime, target); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*bucketNameInventoryTarget){
		func(t *bucketNameInventoryTarget) { t.Account = "" },
		func(t *bucketNameInventoryTarget) { t.Project = "../foreign" },
		func(t *bucketNameInventoryTarget) { t.ProjectNumber = "0" },
		func(t *bucketNameInventoryTarget) { t.Name = "example-*" },
	} {
		bad := target
		change(&bad)
		if _, err := c.boundary.runSDKBucketNameInventory(context.Background(), request, runtime, bad); err == nil {
			t.Fatal("invalid target reached process")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.boundary.runSDKBucketNameInventory(ctx, request, runtime, target); err == nil {
		t.Fatal("canceled request admitted")
	}
	if err := os.WriteFile(runtime.python+"-replacement", []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(runtime.python+"-replacement", runtime.python); err != nil {
		t.Fatal(err)
	}
	if _, err := c.boundary.runSDKBucketNameInventory(context.Background(), request, runtime, target); err == nil {
		t.Fatal("replacement runtime admitted")
	}
}
