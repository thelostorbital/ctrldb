// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDiskGrowthPreviewInputRequiresExplicitExactWorkload(t *testing.T) {
	source, u, month, _ := growthMonthlyWorkloadFixture(t)
	input := growthWorkloadInput{"DiskGrowthWorkloadInputV1", source.inputs.Account, source.inputs.Project, source.approval.Scope().OperationID, month, u}
	raw := growthSourceJSON(t, input)
	pretty, err := json.MarshalIndent(input, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{raw, pretty} {
		got, err := parseGrowthWorkloadInput(data)
		if err != nil || !sameGrowthRecord(got, input) {
			t.Fatal("valid input", err)
		}
	}
	for _, fault := range []string{"missing field", "missing zero", "alias", "duplicate", "nested duplicate", "unknown", "nested unknown", "null quantity", "trailing", "schema", "month", "oversize"} {
		t.Run(fault, func(t *testing.T) {
			var object map[string]any
			if json.Unmarshal(raw, &object) != nil {
				t.Fatal("fixture")
			}
			switch fault {
			case "missing field":
				delete(object, "account")
			case "missing zero":
				delete(object["workload"].(map[string]any)["Archive"].(map[string]any), "retrievalBytes")
			case "alias":
				object["Account"] = object["account"]
				delete(object, "account")
			case "unknown":
				object["unknown"] = true
			case "nested unknown":
				object["workload"].(map[string]any)["unknown"] = true
			case "null quantity":
				object["workload"].(map[string]any)["Archive"].(map[string]any)["retrievalBytes"] = nil
			case "schema":
				object["schema"] = "UnexpectedV1"
			case "month":
				object["month"] = "2026-09-01T00:00:00+01:00"
			}
			changed := growthSourceJSON(t, object)
			switch fault {
			case "duplicate":
				changed = append([]byte(`{"schema":"DiskGrowthWorkloadInputV1",`), raw[1:]...)
			case "nested duplicate":
				changed = bytes.Replace(raw, []byte(`"retrievalBytes":0`), []byte(`"retrievalBytes":0,"retrievalBytes":0`), 1)
			case "trailing":
				changed = append(raw, []byte(`{}`)...)
			case "oversize":
				changed = []byte(strings.Repeat(" ", 128<<10) + string(raw))
			}
			if bytes.Equal(raw, changed) {
				t.Fatal("fault not applied")
			}
			if _, err := parseGrowthWorkloadInput(changed); err == nil {
				t.Fatal("ambiguous workload accepted")
			}
		})
	}
}

func TestDiskGrowthPreviewStopsOnFailedExpiredOrChangedStage(t *testing.T) {
	f := growthReviewFixture(t)
	for _, fault := range []string{"none", "monthly error", "protection error", "availability error", "capacity error", "cancel before", "cancel monthly", "expire protection", "reverse clock", "expanded source", "missing inventory", "different priced workload", "wrong operation", "wrong size", "invalid workload"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			at := f.now
			var calls []string
			errRead := errors.New("synthetic read failure")
			monthly := f.monthly
			op, n, u := f.operation, f.next, f.workload
			if fault == "cancel before" {
				cancel()
			}
			if fault == "wrong operation" {
				op = f.basis.source.approval.Scope().OperationID
			}
			if fault == "wrong size" {
				n = f.basis.source.data.SizeGiB
			}
			if fault == "invalid workload" {
				u.CopyBytes = 0
			}
			if fault == "missing inventory" {
				monthly.retained = nil
			}
			if fault == "different priced workload" {
				changed := f.workload
				changed.CopyBytes++
				checked, err := checkGrowthMonthlyWorkload(f.basis.source, changed, f.month, f.now)
				if err != nil {
					t.Fatal(err)
				}
				var wire diskGrowthMonthlyWire
				if json.Unmarshal(monthly.document, &wire) != nil {
					t.Fatal("receipt")
				}
				wire.Workload = checked.JSON()
				monthly.document = growthSourceJSON(t, wire)
				monthly.documentSHA = backupHash(monthly.document)
			}
			result, err := observeDiskGrowthPreview(ctx, f.basis, op, n, u, f.month, func() time.Time { return at }, time.Minute, growthPreviewReads{
				monthly: func(context.Context) (diskGrowthMonthlyCost, error) {
					calls = append(calls, "monthly")
					if fault == "monthly error" {
						return diskGrowthMonthlyCost{}, errRead
					}
					if fault == "cancel monthly" {
						cancel()
					}
					if fault == "expanded source" {
						f.basis.source.files["unexpected.json"] = []byte(`{}`)
						t.Cleanup(func() { delete(f.basis.source.files, "unexpected.json") })
					}
					return monthly, nil
				},
				protection: func(context.Context) (diskGrowthProtection, error) {
					calls = append(calls, "protection")
					if fault == "protection error" {
						return diskGrowthProtection{}, errRead
					}
					if fault == "expire protection" {
						at = f.protection.ValidUntil
					}
					if fault == "reverse clock" {
						at = f.now.Add(-time.Nanosecond)
					}
					return f.protection, nil
				},
				availability: func(context.Context) (diskGrowthAvailability, error) {
					calls = append(calls, "availability")
					if fault == "availability error" {
						return diskGrowthAvailability{}, errRead
					}
					return f.available, nil
				},
				capacity: func(context.Context) (HostDiskCapacityBinding, error) {
					calls = append(calls, "capacity")
					if fault == "capacity error" {
						return HostDiskCapacityBinding{}, errRead
					}
					return f.capacity, nil
				},
			})
			count := 4
			switch fault {
			case "cancel before", "wrong operation", "wrong size", "invalid workload":
				count = 0
			case "monthly error", "cancel monthly", "expanded source", "missing inventory", "different priced workload":
				count = 1
			case "protection error", "expire protection", "reverse clock":
				count = 2
			case "availability error":
				count = 3
			}
			if len(calls) != count {
				t.Fatal("reads continued after refusal", calls)
			}
			if fault != "none" {
				if err == nil || result.JSON() != nil {
					t.Fatal("failed preview returned review")
				}
				return
			}
			if err != nil || !result.review.ValidAt(f.now) {
				t.Fatal("valid preview", err)
			}
			if strings.Join(calls, ",") != "monthly,protection,availability,capacity" {
				t.Fatal("read sequence", calls)
			}
			preview := DiskGrowthPreview{result}
			for _, raw := range [][]byte{preview.JSON(), preview.EvidenceJSON(), preview.CurrentForecastJSON(), preview.IncrementForecastJSON()} {
				if !json.Valid(raw) {
					t.Fatal("missing artifact")
				}
				raw[0] = '!'
			}
			if !json.Valid(preview.JSON()) || !json.Valid(preview.EvidenceJSON()) || !json.Valid(preview.CurrentForecastJSON()) || !json.Valid(preview.IncrementForecastJSON()) {
				t.Fatal("preview aliases returned data")
			}
		})
	}
	var client *ReadClient
	if _, err := client.ReviewDiskGrowth(context.Background(), DiskGrowthPreviewOptions{}); err == nil {
		t.Fatal("nil client")
	}
}

func TestDiskGrowthDocumentedWorkloadHasExactSupportedShape(t *testing.T) {
	raw, err := os.ReadFile("../../docs/examples/disk-growth-workload.json")
	if err != nil {
		t.Fatal(err)
	}
	input, err := parseGrowthWorkloadInput(raw)
	if err != nil {
		t.Fatal("documented input does not match schema", err)
	}
	if input.Month.Day() != 1 || input.Workload.Backup.BaseBackupCount != 31 || input.Workload.Storage["backup"].Seconds != 2678400 {
		t.Fatal("example calendar quantities")
	}
}
