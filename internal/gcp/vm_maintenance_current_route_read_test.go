// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

func TestOriginalVMMaintenanceCurrentRouteBracketsHomeAndDR(t *testing.T) {
	b, review, now := originalMaintenanceFixture(t)
	h, err := readOriginalVMMaintenanceHistory(b.source.directory, growthSourceJSON(t, review), now)
	if err != nil {
		t.Fatal(err)
	}
	r, s := b.recovery, b.source
	desired, err := host.RenderProvisionedPBMStorage(b.protection.Home.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	homeTarget := r.storageTarget(s)
	metadata, _ := growthRecoveryMetadata(t, r.review, r.replica)
	home := growthStorageSnapshot{growthStorageTarget: homeTarget, Schema: "GrowthRecoveryStorageV1", BucketState: growthStorageBucket{
		Name: homeTarget.Bucket, ProjectNumber: homeTarget.ProjectNumber, Generation: homeTarget.Generation,
		Metageneration: "1", CreatedAt: homeTarget.CreatedAt}, Objects: append([]RestoreObject(nil), r.originalObjects...)}
	home, _, metadata, input, receipt, _, _, _, _ := currentMaintenanceRouteFrom(t, r, home, metadata, desired.SHA256(), now)
	drTarget, dr, _ := maintenanceDRFixture(t, h, now)
	for _, object := range home.Objects {
		if strings.Contains(object.Name, "/oplog/") && strings.HasPrefix(object.Name, homeTarget.Prefix+input.Completed.Name+"/") {
			copy := object
			copy.Bucket, copy.TimeCreated = drTarget.Bucket, now
			dr.Objects = append(dr.Objects, copy)
		}
	}
	slices.SortFunc(dr.Objects, func(a, b RestoreObject) int { return strings.Compare(a.Name, b.Name) })
	for _, fault := range []string{"none", "old backup observation", "nil history", "canceled", "home error", "home metadata missing", "home metadata changed", "home second drift", "home third drift", "DR error", "DR missing", "DR metadata changed", "DR second drift", "expiry during DR", "foreign byte receipt"} {
		t.Run(fault, func(t *testing.T) {
			at := now
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			history := h
			candidate := input
			proof := receipt
			if fault == "old backup observation" {
				candidate.Completed.ObservedAt = now.Add(-45 * time.Second)
				proof.InputSHA256 = candidate.SHA256()
			}
			if fault == "nil history" {
				history = nil
			}
			if fault == "canceled" {
				cancel()
			}
			if fault == "foreign byte receipt" {
				proof.Bucket = "foreign"
			}
			homeReads, homeBodies, drReads, drBodies := 0, 0, 0, 0
			reads := maintenanceCurrentRouteReads{
				homeStorage: func(_ context.Context, target growthStorageTarget) (growthStorageSnapshot, error) {
					homeReads++
					if target != homeTarget {
						t.Fatal("unreviewed home target")
					}
					if fault == "home error" {
						return growthStorageSnapshot{}, errors.New("unavailable")
					}
					copy := home
					copy.Objects = append([]RestoreObject(nil), home.Objects...)
					if fault == "home metadata missing" && homeReads == 1 {
						copy.Objects = copy.Objects[1:]
					}
					if fault == "home second drift" && homeReads == 2 || fault == "home third drift" && homeReads == 3 {
						copy.BucketState.Metageneration = "2"
					}
					return copy, nil
				},
				homeMetadata: func(_ context.Context, object RestoreObject) ([]byte, error) {
					homeBodies++
					if object.Name != homeTarget.Prefix+input.Completed.Name+".pbm.json" {
						t.Fatal("wrong home metadata")
					}
					body := bytes.Clone(metadata)
					if fault == "home metadata changed" {
						body[0] ^= 1
					}
					return body, nil
				},
				drStorage: func(_ context.Context, target growthStorageTarget) (growthStorageSnapshot, error) {
					drReads++
					if target != drTarget {
						t.Fatal("unreviewed DR target")
					}
					if fault == "DR error" {
						return growthStorageSnapshot{}, errors.New("unavailable")
					}
					copy := dr
					copy.Objects = append([]RestoreObject(nil), dr.Objects...)
					if fault == "DR missing" {
						copy.Objects = copy.Objects[1:]
					}
					if fault == "DR second drift" && drReads == 2 {
						copy.BucketState.Metageneration = "2"
					}
					if fault == "expiry during DR" {
						at = receipt.ValidUntil
					}
					return copy, nil
				},
				drMetadata: func(_ context.Context, object RestoreObject) ([]byte, error) {
					drBodies++
					if object.Name != homeTarget.Prefix+input.Completed.Name+".pbm.json" || object.Bucket != drTarget.Bucket {
						t.Fatal("wrong DR metadata")
					}
					body := bytes.Clone(metadata)
					if fault == "DR metadata changed" {
						body[0] ^= 1
					}
					return body, nil
				},
			}
			got, err := observeOriginalVMMaintenanceCurrentRoute(ctx, history, candidate, proof, time.Time{}, func() time.Time { return at }, time.Minute, reads)
			if fault == "none" || fault == "old backup observation" {
				if err != nil || got.HistorySHA256 != h.digest || got.End != candidate.Window.End || got.InputSHA256 != candidate.SHA256() ||
					!storageSHA256Pattern.MatchString(got.HomeSHA256) || !storageSHA256Pattern.MatchString(got.DRSHA256) ||
					got.ValidUntil != receipt.ValidUntil || len(got.pairs) < 4 || homeReads != 3 || homeBodies != 1 || drReads != 2 || drBodies != 1 {
					t.Fatal("incomplete current route observation", got, err, homeReads, homeBodies, drReads, drBodies)
				}
				for _, pair := range got.pairs {
					if pair.Home.Bucket != homeTarget.Bucket || pair.DR.Bucket != drTarget.Bucket || pair.Home.Name != pair.DR.Name || pair.Home.Size != pair.DR.Size || pair.Home.CRC32C != pair.DR.CRC32C {
						t.Fatal("selected byte pair escaped reviewed route")
					}
				}
			} else if err == nil || got.HistorySHA256 != "" {
				t.Fatal("unavailable current route accepted", fault, got)
			}
			if (fault == "nil history" || fault == "canceled" || fault == "foreign byte receipt") && homeReads+homeBodies+drReads+drBodies != 0 {
				t.Fatal("invalid request reached provider readers")
			}
		})
	}
}
