// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package pricing

import (
	"math"
	"testing"
)

func TestRegionalStorageUsageRetainedStatesAndOperations(t *testing.T) {
	u := RegionalStandardStorageUsage{Seconds: 10, LiveBytes: 1, NoncurrentBytes: 2, SoftDeletedBytes: 3, ClassAOperations: 4, ClassBOperations: 5}
	for _, tc := range []struct {
		p              RegionalStorageProduct
		quantity, unit string
	}{{RegionalStandardCapacity, "60", "By.s"}, {RegionalStandardClassA, "4", "count"}, {RegionalStandardClassB, "5", "count"}} {
		q, unit, err := u.BaseQuantity(tc.p)
		if err != nil || string(q) != tc.quantity || unit != tc.unit {
			t.Fatal(q, unit, err)
		}
	}
	u = RegionalStandardStorageUsage{Seconds: 1, NoncurrentBytes: math.MaxInt64, SoftDeletedBytes: math.MaxInt64}
	q, _, err := u.BaseQuantity(RegionalStandardCapacity)
	if err != nil || q != "18446744073709551614" {
		t.Fatal("retained-only capacity overflow or lost", q, err)
	}
	u = RegionalStandardStorageUsage{Seconds: math.MaxInt64, LiveBytes: 2}
	q, _, err = u.BaseQuantity(RegionalStandardCapacity)
	if err != nil || q != "18446744073709551614" {
		t.Fatal("byte-second overflow", q, err)
	}
	u = RegionalStandardStorageUsage{Seconds: 60, ClassAOperations: 10}
	q, _, err = u.BaseQuantity(RegionalStandardClassA)
	if err != nil || q != "10" {
		t.Fatal("operations wrongly multiplied by time", q, err)
	}
}
func TestRegionalStorageUsageRefusesInvalidForecast(t *testing.T) {
	for _, u := range []RegionalStandardStorageUsage{{}, {Seconds: -1}, {Seconds: 1, LiveBytes: -1}, {Seconds: 1, NoncurrentBytes: -1}, {Seconds: 1, SoftDeletedBytes: -1}, {Seconds: 1, ClassAOperations: -1}, {Seconds: 1, ClassBOperations: -1}} {
		if _, _, err := u.BaseQuantity(RegionalStandardCapacity); err == nil {
			t.Fatal("invalid forecast", u)
		}
	}
	if _, _, err := (RegionalStandardStorageUsage{Seconds: 1}).BaseQuantity("unknown"); err == nil {
		t.Fatal("unknown product accepted")
	}
}
