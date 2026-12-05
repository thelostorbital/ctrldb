// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func capacityResponse(raw, size, kind string) string {
	return strings.TrimSuffix(raw, "}") + `,"sizeGb":"` + size + `","type":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/diskTypes/` + kind + `"}`
}

func hostCapacityFixture(t *testing.T) (*ReadClient, string, HostDiskTarget, string, string) {
	t.Helper()
	c, sdk, target := hostDiskReadFixture(t)
	_, _, boot, data := hostDiskFixture(t)
	boot = capacityResponse(boot, "20", "pd-balanced")
	data = capacityResponse(data, "100", "pd-ssd")
	scriptResponse(t, sdk, "compute_disks_describe_2001", boot, 0)
	scriptResponse(t, sdk, "compute_disks_describe_2002", data, 0)
	return c, sdk, target, boot, data
}

func TestObserveHostDiskCapacityBindsWholeObservation(t *testing.T) {
	c, sdk, target, _, _ := hostCapacityFixture(t)
	b, err := c.ObserveHostDiskCapacity(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	boot, data := HostDiskCapacity{20, "pd-balanced"}, HostDiskCapacity{100, "pd-ssd"}
	if b.Boot() != boot || b.Data() != data || b.Attachment().Target() != target || !b.Matches(target, boot, data, fixedClock()) {
		t.Fatal("lost binding")
	}
	for _, at := range []time.Time{fixedClock().Add(-time.Nanosecond), b.Attachment().ValidUntil()} {
		if b.Matches(target, boot, data, at) {
			t.Fatal("invalid lifetime admitted")
		}
	}
	changed := target
	changed.Data.ID = "2999"
	if b.Matches(changed, boot, data, fixedClock()) || b.Matches(target, HostDiskCapacity{21, boot.Type}, data, fixedClock()) || b.Matches(target, boot, HostDiskCapacity{101, data.Type}, fixedClock()) || b.Matches(target, boot, HostDiskCapacity{data.SizeGiB, "pd-standard"}, fixedClock()) || (HostDiskCapacityBinding{}).Matches(target, boot, data, fixedClock()) {
		t.Fatal("changed or empty proof admitted")
	}
	reads := providerReads(t, sdk)
	if len(reads) != 6 {
		t.Fatal("missing repeated reads", reads)
	}
	for _, line := range reads {
		if !strings.Contains(line, " describe ") || strings.Contains(line, "describe example-") || !strings.Contains(line, "--account=operator@example.invalid") || !strings.Contains(line, "--project=example-project") || !strings.Contains(line, "--zone=us-central1-a") {
			t.Fatal("unbound or mutating call", line)
		}
		if strings.Contains(line, "disks describe") && !strings.Contains(line, ",sizeGb,type)") {
			t.Fatal("capacity not projected", line)
		}
	}
}

func TestObserveHostDiskCapacityRefusesDriftAndAmbiguity(t *testing.T) {
	// A field outside the requested mask cannot come from the API (the
	// service applies the mask); duplicate keys still reach the reader raw.
	faults := []string{"boot resized", "data resized", "type changed", "replacement", "detached", "numeric size", "zero", "leading zero", "overflow", "too large", "missing size", "null size", "missing type", "foreign type project", "foreign type zone", "unsupported type", "duplicate", "case", "trailing", "provider failure", "expired", "backward clock"}
	for _, fault := range faults {
		t.Run(fault, func(t *testing.T) {
			c, sdk, target, boot, data := hostCapacityFixture(t)
			changed := data
			switch fault {
			case "boot resized":
				scriptResponseSequence(t, sdk, "compute_disks_describe_2001", boot, strings.Replace(boot, `"20"`, `"21"`, 1))
			case "data resized":
				scriptResponseSequence(t, sdk, "compute_disks_describe_2002", data, strings.Replace(data, `"100"`, `"101"`, 1))
			case "type changed":
				scriptResponseSequence(t, sdk, "compute_disks_describe_2002", data, strings.Replace(data, "pd-ssd", "pd-balanced", 1))
			case "replacement":
				changed = strings.Replace(data, `"id":"2002"`, `"id":"2999"`, 1)
			case "detached":
				changed = strings.Replace(data, "instances/example-node", "instances/foreign-node", 1)
			case "numeric size":
				changed = strings.Replace(data, `"sizeGb":"100"`, `"sizeGb":100`, 1)
			case "zero":
				changed = strings.Replace(data, `"100"`, `"0"`, 1)
			case "leading zero":
				changed = strings.Replace(data, `"100"`, `"0100"`, 1)
			case "overflow":
				changed = strings.Replace(data, `"100"`, `"9223372036854775808"`, 1)
			case "too large":
				changed = strings.Replace(data, `"100"`, `"65537"`, 1)
			case "missing size":
				changed = strings.Replace(data, `,"sizeGb":"100"`, "", 1)
			case "null size":
				changed = strings.Replace(data, `"sizeGb":"100"`, `"sizeGb":null`, 1)
			case "missing type":
				changed = strings.Replace(data, "pd-ssd", "", 1)
			case "foreign type project":
				changed = strings.Replace(data, "projects/example-project/zones/us-central1-a/diskTypes", "projects/foreign-project/zones/us-central1-a/diskTypes", 1)
			case "foreign type zone":
				changed = strings.Replace(data, "zones/us-central1-a/diskTypes", "zones/us-central1-b/diskTypes", 1)
			case "unsupported type":
				changed = strings.Replace(data, "pd-ssd", "hyperdisk-balanced", 1)
			case "duplicate":
				changed = strings.Replace(data, `"sizeGb":"100"`, `"sizeGb":"100","sizeGb":"100"`, 1)
			case "case":
				changed = strings.Replace(data, "sizeGb", "SizeGb", 1)
			case "unknown":
				changed = strings.Replace(data, `"sizeGb":`, `"unknown":null,"sizeGb":`, 1)
			case "trailing":
				changed += "{}"
			case "provider failure":
				scriptResponse(t, sdk, "compute_disks_describe_2002", "SYNTHETIC_SECRET_VALUE", 1)
			case "expired", "backward clock":
				calls := 0
				c.clock = func() time.Time {
					calls++
					if calls == 1 {
						return fixedClock()
					}
					if fault == "expired" {
						return fixedClock().Add(time.Minute)
					}
					return fixedClock().Add(-time.Second)
				}
			}
			if changed != data {
				scriptResponse(t, sdk, "compute_disks_describe_2002", changed, 0)
			}
			b, err := c.ObserveHostDiskCapacity(context.Background(), target)
			if err == nil || b != (HostDiskCapacityBinding{}) {
				t.Fatal("invalid observation admitted")
			}
			if strings.Contains(err.Error(), "SYNTHETIC_SECRET_VALUE") {
				t.Fatal("provider output leaked")
			}
			for _, line := range providerReads(t, sdk) {
				if !strings.Contains(line, " describe ") {
					t.Fatal("mutation on refusal", line)
				}
			}
		})
	}
}

func TestHostDiskCapacityRequiresExplicitValidTarget(t *testing.T) {
	c, sdk, target, _, _ := hostCapacityFixture(t)
	target.Data.ID = target.Boot.ID
	if b, err := c.ObserveHostDiskCapacity(context.Background(), target); err == nil || b != (HostDiskCapacityBinding{}) {
		t.Fatal("invalid target admitted")
	}
	if len(commandLog(t, sdk)) != 0 {
		t.Fatal("invalid target dispatched provider")
	}
}

func TestHostDiskCapacityDoesNotBroadenAttachmentProjection(t *testing.T) {
	c, sdk, target, _, _ := hostCapacityFixture(t)
	if _, err := c.ObserveHostDisks(context.Background(), target); err != nil {
		t.Fatal("attachment observation refused", err)
	}
	// The service applies the request's field mask, so the attachment read
	// must not ask for capacity fields at all.
	disks := 0
	for _, line := range providerReads(t, sdk) {
		if strings.Contains(line, "disks describe") {
			disks++
			if strings.Contains(line, "sizeGb") || strings.Contains(line, "type") {
				t.Fatal("attachment projection broadened to capacity", line)
			}
		}
	}
	if disks == 0 {
		t.Fatal("attachment disks not read")
	}
}
