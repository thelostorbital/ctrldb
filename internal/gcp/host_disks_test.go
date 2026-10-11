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

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func hostDiskFixture(t *testing.T) (HostDiskTarget, string, string, string) {
	t.Helper()
	created := fixedClock().Add(-time.Hour)
	target := HostDiskTarget{Account: "operator@example.invalid", Project: "example-project", Zone: "us-central1-a", Instance: ComputeIdentity{"example-node", "1001", created}, Boot: HostDiskIdentity{ComputeIdentity{"example-boot", "2001", created}, "example-boot"}, Data: HostDiskIdentity{ComputeIdentity{"example-data", "2002", created}, "example-data"}}
	base := "https://www.googleapis.com/compute/v1/"
	compute := func(id ComputeIdentity, status, collection string) hostComputeWire {
		return hostComputeWire{id.ID, id.Name, base + hostComputePath(target, collection, id.Name), base + "projects/example-project/zones/us-central1-a", created.Format(time.RFC3339Nano), status}
	}
	zero, one := 0, 1
	yes, no := true, false
	instance := hostInstanceWire{compute(target.Instance, "RUNNING", "instances"), []hostAttachmentWire{
		{base + hostComputePath(target, "disks", target.Boot.Name), target.Boot.Device, &zero, &yes, &no, "SCSI", "READ_WRITE", "PERSISTENT"},
		{base + hostComputePath(target, "disks", target.Data.Name), target.Data.Device, &one, &no, &no, "SCSI", "READ_WRITE", "PERSISTENT"},
	}}
	user := []string{base + hostComputePath(target, "instances", target.Instance.Name)}
	encode := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	return target, encode(instance), encode(hostDiskWire{compute(target.Boot.ComputeIdentity, "READY", "disks"), user}), encode(hostDiskWire{compute(target.Data.ComputeIdentity, "READY", "disks"), user})
}
func hostDiskReadFixture(t *testing.T) (*ReadClient, string, HostDiskTarget) {
	t.Helper()
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
		t.Fatal(err)
	}
	target, instance, boot, data := hostDiskFixture(t)
	scriptResponse(t, sdk, "compute_instances_describe_1001", instance, 0)
	scriptResponse(t, sdk, "compute_disks_describe_2001", boot, 0)
	scriptResponse(t, sdk, "compute_disks_describe_2002", data, 0)
	return c, sdk, target
}
func TestObserveHostDisksBindsIncarnationsAndGuestNames(t *testing.T) {
	c, sdk, target := hostDiskReadFixture(t)
	b, err := c.ObserveHostDisks(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	request := hostoperation.Request{Project: target.Project, Zone: target.Zone, InstanceID: target.Instance.ID, BootDevice: target.Boot.Device, DataDevice: target.Data.Device, ExpiresAt: fixedClock().Add(time.Hour)}
	if !b.MatchesHost(request, fixedClock()) || b.Target() != target || b.ObservedAt() != fixedClock() {
		t.Fatal("lost host binding")
	}
	if b.MatchesHost(request, b.ValidUntil()) || b.MatchesHost(request, fixedClock().Add(-time.Second)) || (HostDiskBinding{}).MatchesHost(request, fixedClock()) {
		t.Fatal("invalid evidence admitted")
	}
	request.DataDevice = "foreign-data"
	if b.MatchesHost(request, fixedClock()) {
		t.Fatal("retargeted host admitted")
	}
	log := providerCommandLog(t, sdk)
	if len(log) != 10 {
		t.Fatal("missing repeated provider observations", log)
	}
	for _, line := range log[4:] {
		if !strings.Contains(line, " describe ") || !strings.Contains(line, "--zone=us-central1-a") || !strings.Contains(line, "--account=operator@example.invalid") || !strings.Contains(line, "--project=example-project") {
			t.Fatal("unbound read", line)
		}
		if strings.Contains(line, "instances describe") && !strings.Contains(line, "disks[].source,disks[].deviceName,disks[].index,disks[].boot,disks[].autoDelete,disks[].interface,disks[].mode,disks[].type") {
			t.Fatal("disk array projection lost", line)
		}
		if strings.Contains(line, "describe example-") || strings.Contains(line, " delete ") {
			t.Fatal("name fallback or mutation", line)
		}
	}
}
func TestObserveHostDisksRejectsDriftAndProviderFailure(t *testing.T) {
	for _, fault := range []string{"replacement", "attachment", "disk user", "creation time", "provider refusal", "second pass", "disk replaced between reads", "disk detached between reads", "expired", "backward clock"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, target := hostDiskReadFixture(t)
			_, instance, boot, data := hostDiskFixture(t)
			switch fault {
			case "replacement":
				scriptResponse(t, sdk, "compute_disks_describe_2002", strings.Replace(data, `"id":"2002"`, `"id":"2999"`, 1), 0)
			case "attachment":
				scriptResponse(t, sdk, "compute_instances_describe_1001", strings.Replace(instance, `"deviceName":"example-data"`, `"deviceName":"foreign-data"`, 1), 0)
			case "disk user":
				scriptResponse(t, sdk, "compute_disks_describe_2001", strings.Replace(boot, "instances/example-node", "instances/foreign-node", 1), 0)
			case "creation time":
				target.Data.CreatedAt = target.Data.CreatedAt.Add(-time.Second)
			case "provider refusal":
				scriptResponse(t, sdk, "compute_disks_describe_2002", `{"error":"SYNTHETIC_SECRET_VALUE"}`, 1)
			case "second pass":
				scriptResponseSequence(t, sdk, "compute_instances_describe_1001", instance, strings.Replace(instance, `"status":"RUNNING"`, `"status":"STOPPING"`, 1))
			case "disk replaced between reads":
				scriptResponseSequence(t, sdk, "compute_disks_describe_2002", data, strings.Replace(data, `"id":"2002"`, `"id":"2999"`, 1))
			case "disk detached between reads":
				var detached hostDiskWire
				if err := json.Unmarshal([]byte(data), &detached); err != nil {
					t.Fatal(err)
				}
				detached.Users = nil
				changed, err := json.Marshal(detached)
				if err != nil {
					t.Fatal(err)
				}
				scriptResponseSequence(t, sdk, "compute_disks_describe_2002", data, string(changed))
			case "expired", "backward clock":
				count := 0
				c.clock = func() time.Time {
					count++
					if count == 1 {
						return fixedClock()
					}
					if fault == "expired" {
						return fixedClock().Add(time.Minute)
					}
					return fixedClock().Add(-time.Second)
				}
			}
			b, err := c.ObserveHostDisks(context.Background(), target)
			if err == nil || !b.ObservedAt().IsZero() {
				t.Fatal("bad observation returned usable proof")
			}
			if strings.Contains(err.Error(), "SYNTHETIC_SECRET_VALUE") {
				t.Fatal("provider output leaked")
			}
		})
	}
}
func TestObserveHostDisksRejectsInvalidTargetBeforeProvider(t *testing.T) {
	for _, fault := range []string{"name", "id", "zero id", "overflow", "same disk", "same device", "zone", "account", "future creation", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, target := hostDiskReadFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "name":
				target.Data.Name = "--foreign"
			case "id":
				target.Instance.ID = "example-node"
			case "zero id":
				target.Data.ID = "02002"
			case "overflow":
				target.Boot.ID = "18446744073709551616"
			case "same disk":
				target.Data.ID = target.Boot.ID
			case "same device":
				target.Data.Device = target.Boot.Device
			case "zone":
				target.Zone = "us-central1"
			case "account":
				target.Account = ""
			case "future creation":
				target.Instance.CreatedAt = fixedClock().Add(time.Second)
			case "canceled":
				cancel()
			}
			if _, err := c.ObserveHostDisks(ctx, target); err == nil {
				t.Fatal("bad target accepted")
			}
			if len(commandLog(t, sdk)) != 0 {
				t.Fatal("invalid target dispatched provider")
			}
		})
	}
}
func TestHostDiskParserRefusesAmbiguousOrUnsafeAttachments(t *testing.T) {
	target, instance, _, _ := hostDiskFixture(t)
	for _, fault := range []string{"unknown", "case", "duplicate", "trailing", "missing boot", "null index", "auto delete", "nvme", "read only", "scratch", "duplicate index", "extra disk", "foreign source", "foreign zone", "null disks"} {
		t.Run(fault, func(t *testing.T) {
			raw := instance
			switch fault {
			case "unknown":
				raw = strings.Replace(raw, `"id":"1001"`, `"unexpected":true,"id":"1001"`, 1)
			case "case":
				raw = strings.Replace(raw, `"id":`, `"ID":`, 1)
			case "duplicate":
				raw = strings.Replace(raw, `"id":"1001"`, `"id":"1001","id":"1001"`, 1)
			case "trailing":
				raw += "{}"
			case "missing boot":
				raw = strings.Replace(raw, `"boot":false,`, "", 1)
			case "null index":
				raw = strings.Replace(raw, `"index":1`, `"index":null`, 1)
			case "auto delete":
				raw = strings.Replace(raw, `"autoDelete":false`, `"autoDelete":true`, 1)
			case "nvme":
				raw = strings.Replace(raw, "SCSI", "NVME", 1)
			case "read only":
				raw = strings.Replace(raw, "READ_WRITE", "READ_ONLY", 1)
			case "scratch":
				raw = strings.Replace(raw, "PERSISTENT", "SCRATCH", 1)
			case "duplicate index":
				raw = strings.Replace(raw, `"index":1`, `"index":0`, 1)
			case "extra disk":
				raw = strings.Replace(raw, `"disks":[`, `"disks":[{},`, 1)
			case "foreign source":
				raw = strings.Replace(raw, "disks/example-data", "disks/foreign-data", 1)
			case "foreign zone":
				raw = strings.Replace(raw, "zones/us-central1-a", "zones/us-central1-b", 1)
			case "null disks":
				raw = raw[:strings.Index(raw, `"disks":`)] + `"disks":null}`
			}
			var w hostInstanceWire
			if decodeHostDiskJSON([]byte(raw), &w) == nil && w.matches(target) {
				t.Fatal("ambiguous or unsafe attachment accepted")
			}
		})
	}
}
