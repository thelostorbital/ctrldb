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

func powerReadbackFixture(t *testing.T, action string) (*ReadClient, string, instancePowerSubmission, instancePowerExpectation, string, string, string) {
	t.Helper()
	c, sdk, host, boot, data := hostCapacityFixture(t)
	expected := instancePowerExpectation{host, HostDiskCapacity{20, "pd-balanced"}, HostDiskCapacity{100, "pd-ssd"}, "e2-standard-2"}
	target, raw, _, _ := instancePowerSubmissionFixture(t, action)
	target.InstanceID = host.Instance.ID
	dispatched, received := fixedClock().Add(-10*time.Second), fixedClock().Add(-5*time.Second)
	var op map[string]any
	if json.Unmarshal(raw, &op) != nil {
		t.Fatal("operation fixture")
	}
	op["targetId"], op["targetLink"] = host.Instance.ID, "https://www.googleapis.com/compute/v1/projects/"+host.Project+"/zones/"+host.Zone+"/instances/"+host.Instance.ID
	op["insertTime"], op["startTime"], op["endTime"] = dispatched.Add(time.Second), dispatched.Add(2*time.Second), dispatched.Add(4*time.Second)
	raw, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	submission, err := parseInstancePowerSubmission(raw, target, dispatched, received)
	if err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, "compute_operations_describe_operation-example", string(raw), 0)
	_, vm, _, _ := hostDiskFixture(t)
	if action == "stop" {
		vm = strings.Replace(vm, `"status":"RUNNING"`, `"status":"TERMINATED"`, 1)
	}
	vm = strings.TrimSuffix(vm, "}") + `,"deletionProtection":true,"machineType":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/machineTypes/e2-standard-2"}`
	scriptResponse(t, sdk, "compute_instances_describe_1001", vm, 0)
	return c, sdk, submission, expected, vm, boot, data
}

func powerReadbackCalls(t *testing.T, sdk string) (operations, instances, disks int) {
	t.Helper()
	for _, call := range commandLog(t, sdk) {
		if !strings.Contains(call, "compute ") {
			continue
		}
		if !strings.Contains(call, "--account=operator@example.invalid") ||
			!strings.Contains(call, "--project=example-project") ||
			!strings.Contains(call, "--zone=us-central1-a") {
			t.Fatal("unbound provider scope", call)
		}
		switch {
		case strings.Contains(call, "compute operations describe operation-example "):
			operations++
		case strings.Contains(call, "compute instances describe 1001 "):
			if !strings.Contains(call, ",deletionProtection,machineType)") {
				t.Fatal("protection or machine type omitted", call)
			}
			instances++
		case strings.Contains(call, "compute disks describe 2001 "), strings.Contains(call, "compute disks describe 2002 "):
			if !strings.Contains(call, ",sizeGb,type)") {
				t.Fatal("disk capacity omitted", call)
			}
			disks++
		default:
			t.Fatal("power readback searched, mutated, or used a name instead of numeric identity", call)
		}
	}
	return
}

func TestNumericInstancePowerReadbackBindsStateAndOriginalDisks(t *testing.T) {
	for _, action := range []string{"stop", "start"} {
		t.Run(action, func(t *testing.T) {
			c, sdk, submission, expected, _, _, _ := powerReadbackFixture(t, action)
			got, err := c.observeOriginalInstancePower(context.Background(), submission, expected, "123456789", fixedClock().Add(20*time.Second), time.Millisecond)
			if err != nil || !got.current(expected, action, fixedClock()) || !bytes.Equal(got.operation, submission.response) {
				t.Fatal("power readback incomplete", err)
			}
			if got.current(expected, action, got.validUntil) || got.current(expected, action, got.observedAt.Add(-time.Nanosecond)) {
				t.Fatal("power proof escaped its lifetime")
			}
			changed := expected
			changed.host.Data.ID = "2999"
			if got.current(changed, action, fixedClock()) || got.current(expected, "delete", fixedClock()) ||
				(instancePowerReadback{}).current(expected, action, fixedClock()) {
				t.Fatal("unbound readback accepted")
			}
			for _, raw := range got.instances {
				if len(raw) == 0 {
					t.Fatal("missing VM bracket")
				}
			}
			for _, pass := range got.disks {
				for _, raw := range pass {
					if len(raw) == 0 {
						t.Fatal("missing repeated disk read")
					}
				}
			}
			op, vm, disk := powerReadbackCalls(t, sdk)
			if op != 1 || vm != 3 || disk != 4 {
				t.Fatal("missing complete readback", op, vm, disk)
			}
		})
	}
}

func TestNumericInstancePowerReadbackRefusesInvalidExpectationBeforeProvider(t *testing.T) {
	for _, fault := range []string{"target", "capacity", "type", "machine", "expired", "future", "deadline", "canceled", "nil client", "interval", "no ttl", "empty submission"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, submission, expected, _, _, _ := powerReadbackFixture(t, "stop")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			until, interval := fixedClock().Add(20*time.Second), time.Millisecond
			switch fault {
			case "target":
				expected.host.Instance.ID = "1999"
			case "capacity":
				expected.data.SizeGiB = 0
			case "type":
				expected.boot.Type = "unknown"
			case "machine":
				expected.machineType = ""
			case "expired":
				until = fixedClock()
			case "future":
				submission.receivedAt = fixedClock().Add(time.Second)
			case "deadline":
				until = fixedClock().Add(16 * time.Minute)
			case "canceled":
				cancel()
			case "nil client":
				c = nil
			case "interval":
				interval = 0
			case "no ttl":
				c.evidenceTTL = 0
			case "empty submission":
				submission = instancePowerSubmission{}
			}
			got, err := c.observeOriginalInstancePower(ctx, submission, expected, "123456789", until, interval)
			if err == nil || !got.observedAt.IsZero() || len(commandLog(t, sdk)) != 0 {
				t.Fatal("invalid readback input contacted provider", fault, err)
			}
		})
	}
}

func TestNumericInstancePowerReadbackRefusesDriftAndAmbiguousMetadata(t *testing.T) {
	for _, fault := range []string{
		"operation failed", "replacement VM", "wrong state", "machine changed",
		"unprotected", "missing protection", "null protection", "auto delete",
		"replacement attachment", "duplicate", "alias", "unknown", "trailing",
		"replacement disk", "detached disk", "disk resized", "type changed",
		"disk drift between passes", "VM drift at final bracket", "provider denied",
		"expired during read", "clock reversal", "canceled during read",
	} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, submission, expected, vm, _, data := powerReadbackFixture(t, "stop")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			changedVM, changedData := vm, data
			switch fault {
			case "operation failed":
				scriptResponse(t, sdk, "compute_operations_describe_operation-example", "SYNTHETIC_SECRET", 1)
			case "replacement VM":
				changedVM = strings.Replace(vm, `"id":"1001"`, `"id":"1999"`, 1)
			case "wrong state":
				changedVM = strings.Replace(vm, `"TERMINATED"`, `"RUNNING"`, 1)
			case "machine changed":
				changedVM = strings.Replace(vm, "e2-standard-2", "e2-standard-4", 1)
			case "unprotected":
				changedVM = strings.Replace(vm, `"deletionProtection":true`, `"deletionProtection":false`, 1)
			case "missing protection":
				changedVM = strings.Replace(vm, `,"deletionProtection":true`, "", 1)
			case "null protection":
				changedVM = strings.Replace(vm, `"deletionProtection":true`, `"deletionProtection":null`, 1)
			case "auto delete":
				changedVM = strings.Replace(vm, `"autoDelete":false`, `"autoDelete":true`, 1)
			case "replacement attachment":
				changedVM = strings.Replace(vm, "disks/example-data", "disks/replacement-data", 1)
			case "duplicate":
				changedVM = strings.Replace(vm, `"id":`, `"id":"1001","id":`, 1)
			case "alias":
				changedVM = strings.Replace(vm, "deletionProtection", "DeletionProtection", 1)
			case "unknown":
				changedVM = strings.TrimSuffix(vm, "}") + `,"futureField":null}`
			case "trailing":
				changedVM += "{}"
			case "replacement disk":
				changedData = strings.Replace(data, `"id":"2002"`, `"id":"2999"`, 1)
			case "detached disk":
				changedData = strings.Replace(data, "instances/example-node", "instances/foreign-node", 1)
			case "disk resized":
				changedData = strings.Replace(data, `"sizeGb":"100"`, `"sizeGb":"101"`, 1)
			case "type changed":
				changedData = strings.Replace(data, "pd-ssd", "pd-balanced", 1)
			case "disk drift between passes":
				scriptResponseSequence(t, sdk, "compute_disks_describe_2002", data, strings.Replace(data, `"sizeGb":"100"`, `"sizeGb":"101"`, 1))
			case "VM drift at final bracket":
				scriptResponseSequence(t, sdk, "compute_instances_describe_1001", vm, vm, strings.Replace(vm, `"TERMINATED"`, `"STOPPING"`, 1))
			case "provider denied":
				scriptResponse(t, sdk, "compute_disks_describe_2002", "SYNTHETIC_SECRET", 1)
			case "expired during read", "clock reversal", "canceled during read":
				c.clock = func() time.Time {
					for _, call := range commandLog(t, sdk) {
						if strings.Contains(call, "compute instances describe 1001 ") {
							switch fault {
							case "expired during read":
								return fixedClock().Add(time.Minute)
							case "clock reversal":
								return fixedClock().Add(-time.Second)
							default:
								cancel()
							}
						}
					}
					return fixedClock()
				}
			}
			if changedVM != vm {
				scriptResponse(t, sdk, "compute_instances_describe_1001", changedVM, 0)
			}
			if changedData != data {
				scriptResponse(t, sdk, "compute_disks_describe_2002", changedData, 0)
			}
			got, err := c.observeOriginalInstancePower(ctx, submission, expected, "123456789", fixedClock().Add(20*time.Second), time.Millisecond)
			if err == nil || !got.observedAt.IsZero() || got.current(expected, "stop", fixedClock()) || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("drift accepted or provider output leaked", fault, err)
			}
			_, instances, disks := powerReadbackCalls(t, sdk)
			if fault == "operation failed" && instances+disks != 0 {
				t.Fatal("failed operation continued to VM readback")
			}
			if fault == "VM drift at final bracket" && (instances != 3 || disks != 4) {
				t.Fatal("test did not reach the final VM bracket", instances, disks)
			}
		})
	}
}

func TestHostDiskBindingStillRejectsTerminatedInstance(t *testing.T) {
	c, sdk, target := hostDiskReadFixture(t)
	_, vm, _, _ := hostDiskFixture(t)
	scriptResponse(t, sdk, "compute_instances_describe_1001", strings.Replace(vm, `"RUNNING"`, `"TERMINATED"`, 1), 0)
	if got, err := c.ObserveHostDisks(context.Background(), target); err == nil || got != (HostDiskBinding{}) {
		t.Fatal("power readback broadened the running-only host attachment contract")
	}
}
