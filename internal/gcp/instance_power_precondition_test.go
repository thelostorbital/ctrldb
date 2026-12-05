// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestNumericInstancePowerPreconditionBindsRequestAndPreState(t *testing.T) {
	for _, action := range []string{"stop", "start"} {
		t.Run(action, func(t *testing.T) {
			opposite := "start"
			if action == "start" {
				opposite = "stop"
			}
			c, sdk, submission, expected, _, _, _ := powerReadbackFixture(t, opposite)
			target := submission.target
			target.Action = action
			got, err := c.observeOriginalInstancePowerPrecondition(context.Background(), target, expected, "123456789", fixedClock().Add(time.Hour))
			if err != nil || !got.current(target, expected, fixedClock()) {
				t.Fatal("precondition rejected", err)
			}
			if got.validUntil.After(fixedClock().Add(time.Minute)) ||
				got.current(target, expected, got.validUntil) ||
				got.current(target, expected, got.observedAt.Add(-time.Nanosecond)) {
				t.Fatal("precondition escaped its short lifetime")
			}
			changed := target
			changed.RequestID = "22222222-2222-4222-8222-222222222222"
			other := expected
			other.data.SizeGiB++
			if got.current(changed, expected, fixedClock()) || got.current(target, other, fixedClock()) ||
				(instancePowerPrecondition{}).current(target, expected, fixedClock()) {
				t.Fatal("precondition escaped original request or deployment")
			}
			operations, instances, disks := powerReadbackCalls(t, sdk)
			if operations != 0 || instances != 3 || disks != 4 {
				t.Fatal("precondition did not exclusively read original VM and disks", operations, instances, disks)
			}
		})
	}
}

func TestNumericInstancePowerPreconditionRefusesBeforeProvider(t *testing.T) {
	for _, fault := range []string{"action", "request", "account", "project", "zone", "instance", "number", "capacity", "expired", "canceled", "nil client", "no ttl"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, submission, expected, _, _, _ := powerReadbackFixture(t, "start")
			target := submission.target
			target.Action = "stop"
			number, until := "123456789", fixedClock().Add(time.Minute)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "action":
				target.Action = "delete"
			case "request":
				target.RequestID = ""
			case "account":
				target.Account = "other@example.invalid"
			case "project":
				target.Project = "other-project"
			case "zone":
				target.Zone = "us-central1-b"
			case "instance":
				target.InstanceID = "9999"
			case "number":
				number = ""
			case "capacity":
				expected.boot.SizeGiB = 0
			case "expired":
				until = fixedClock()
			case "canceled":
				cancel()
			case "nil client":
				c = nil
			case "no ttl":
				c.evidenceTTL = 0
			}
			got, err := c.observeOriginalInstancePowerPrecondition(ctx, target, expected, number, until)
			if err == nil || got.current(target, expected, fixedClock()) || len(commandLog(t, sdk)) != 0 {
				t.Fatal("invalid precondition contacted provider", fault, err)
			}
		})
	}
}

func TestNumericInstancePowerPreconditionRefusesDriftAndInterruptedReads(t *testing.T) {
	for _, fault := range []string{"wrong state", "replacement VM", "unprotected", "replacement disk", "final bracket", "denied", "expired", "clock reversal", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, submission, expected, vm, _, data := powerReadbackFixture(t, "start")
			target := submission.target
			target.Action = "stop"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "wrong state":
				scriptResponse(t, sdk, "compute_instances_describe_1001", strings.Replace(vm, `"RUNNING"`, `"TERMINATED"`, 1), 0)
			case "replacement VM":
				scriptResponse(t, sdk, "compute_instances_describe_1001", strings.Replace(vm, `"id":"1001"`, `"id":"1999"`, 1), 0)
			case "unprotected":
				scriptResponse(t, sdk, "compute_instances_describe_1001", strings.Replace(vm, `"deletionProtection":true`, `"deletionProtection":false`, 1), 0)
			case "replacement disk":
				scriptResponse(t, sdk, "compute_disks_describe_2002", strings.Replace(data, `"id":"2002"`, `"id":"2999"`, 1), 0)
			case "final bracket":
				scriptResponseSequence(t, sdk, "compute_instances_describe_1001", vm, vm, strings.Replace(vm, `"RUNNING"`, `"STOPPING"`, 1))
			case "denied":
				scriptResponse(t, sdk, "compute_disks_describe_2002", "SYNTHETIC_SECRET", 1)
			default:
				c.clock = func() time.Time {
					for _, call := range commandLog(t, sdk) {
						if strings.Contains(call, "compute disks describe 2002 ") {
							switch fault {
							case "expired":
								return fixedClock().Add(2 * time.Minute)
							case "clock reversal":
								return fixedClock().Add(-time.Second)
							case "canceled":
								cancel()
							}
						}
					}
					return fixedClock()
				}
			}
			got, err := c.observeOriginalInstancePowerPrecondition(ctx, target, expected, "123456789", fixedClock().Add(time.Minute))
			if err == nil || !got.observedAt.IsZero() || got.current(target, expected, fixedClock()) ||
				strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("invalid precondition accepted or output leaked", fault, err)
			}
			operations, instances, disks := powerReadbackCalls(t, sdk)
			if operations != 0 {
				t.Fatal("precondition followed a provider operation")
			}
			if fault == "final bracket" && (instances != 3 || disks != 4) {
				t.Fatal("did not reach final bracket", instances, disks)
			}
		})
	}
}
