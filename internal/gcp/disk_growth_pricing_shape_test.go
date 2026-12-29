// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

func TestDiskGrowthPricingShapeFreshReadsWithoutRenewingPlan(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	now = now.Add(24 * time.Hour)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	var plan struct{ PricingShape observation.MachineType }
	if json.Unmarshal(source.plan.JSON(), &plan) != nil || plan.PricingShape.Name == "" {
		t.Fatal("shape fixture")
	}
	if review, err := source.plan.Review(now); err != nil || review.Validity == "current" {
		t.Fatal("expired plan fixture", err)
	}
	for _, fault := range []string{"none", "unrelated", "missing", "duplicate", "conflicting duplicate", "changed cpu", "changed memory", "changed zone", "deprecated", "identity error", "foreign project number", "identity drift", "machine error", "expiry", "clock regression", "cancel", "custody"} {
		t.Run(fault, func(t *testing.T) {
			at := now
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			identities, lists := 0, 0
			read := growthPricingShapeReads{
				identity: func(ctx context.Context, expected commandContext) (commandContext, error) {
					identities++
					if expected.account != source.inputs.Account || expected.project != source.inputs.Project || expected.region != source.inputs.Region || expected.zone != source.inputs.Zone {
						t.Fatal("wrong scope")
					}
					expected.projectNumber = source.number
					if fault == "identity error" {
						return commandContext{}, errors.New("unavailable")
					}
					if fault == "foreign project number" || (fault == "identity drift" && identities == 2) {
						expected.projectNumber = "999999999999"
					}
					return expected, nil
				},
				machines: func(ctx context.Context, common commandContext) ([]observation.MachineType, error) {
					lists++
					if common.projectNumber != source.number || ctx.Err() != nil {
						t.Fatal("invalid reader scope")
					}
					m := plan.PricingShape
					if lists == 2 {
						switch fault {
						case "missing":
							return []observation.MachineType{}, nil
						case "duplicate":
							return []observation.MachineType{m, m}, nil
						case "conflicting duplicate":
							other := m
							other.MemoryMiB++
							return []observation.MachineType{m, other}, nil
						case "changed cpu":
							m.GuestCPUs++
						case "changed memory":
							m.MemoryMiB++
						case "changed zone":
							m.Zone = "us-central1-z"
						case "deprecated":
							m.Deprecated = true
						case "machine error":
							return nil, errors.New("unavailable")
						case "expiry":
							at = now.Add(time.Minute)
						case "clock regression":
							at = now.Add(-time.Second)
						case "cancel":
							cancel()
						case "custody":
							path := filepath.Join(dir.Path(), "deployment-approval-"+approval.Scope().OperationID+".json")
							raw, e := os.ReadFile(path)
							if e != nil {
								t.Fatal(e)
							}
							t.Cleanup(func() {
								if os.WriteFile(path, raw, 0600) != nil {
									t.Error("restore")
								}
							})
							if os.WriteFile(path, []byte(`{}`), 0600) != nil {
								t.Fatal("corrupt")
							}
						}
					}
					if fault == "unrelated" {
						other := m
						other.Name = "unrelated-shape"
						return []observation.MachineType{other, m}, nil
					}
					return []observation.MachineType{m}, nil
				},
			}
			got, e := observeGrowthPricingShape(ctx, source, func() time.Time { return at }, time.Minute, read)
			if fault == "none" || fault == "unrelated" {
				files, _ := json.Marshal(source.files)
				if e != nil || got.Machine != plan.PricingShape || got.SourceSHA256 != backupHash(files) || got.ObservedAt != now || got.ValidUntil != now.Add(time.Minute) || identities != 2 || lists != 2 {
					t.Fatal("fresh pricing shape", e)
				}
			} else if e == nil || got.SourceSHA256 != "" {
				t.Fatal("invalid shape accepted")
			}
			if (fault == "identity error" || fault == "foreign project number") && lists != 0 {
				t.Fatal("machine read after failed identity")
			}
		})
	}
}
