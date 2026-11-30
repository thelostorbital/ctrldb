// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func growthControllerCapacitySDK(t *testing.T, f growthReviewFixtureInputs, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("provider state", err)
	}
	source := f.basis.source
	target := source.host
	base := "https://www.googleapis.com/compute/v1/"
	compute := func(id ComputeIdentity, status, collection string) hostComputeWire {
		return hostComputeWire{id.ID, id.Name, base + hostComputePath(target, collection, id.Name), base + "projects/" + target.Project + "/zones/" + target.Zone, id.CreatedAt.Format(time.RFC3339Nano), status}
	}
	zero, one, yes, no := 0, 1, true, false
	instance := hostInstanceWire{compute(target.Instance, "RUNNING", "instances"), []hostAttachmentWire{
		{base + hostComputePath(target, "disks", target.Boot.Name), target.Boot.Device, &zero, &yes, &no, "SCSI", "READ_WRITE", "PERSISTENT"},
		{base + hostComputePath(target, "disks", target.Data.Name), target.Data.Device, &one, &no, &no, "SCSI", "READ_WRITE", "PERSISTENT"},
	}}
	scriptResponse(t, state.SDK, "compute_instances_describe_"+target.Instance.ID, string(growthSourceJSON(t, instance)), 0)
	projection := "--format=json(" + instanceReadbackProjection + ")"
	scriptResponse(t, state.SDK, "compute_instances_describe_"+target.Instance.ID+"."+backupHash([]byte(projection)), string(growthLoginVMFixture(t, source)), 0)
	// The official client sends its own field mask for the same readback.
	googleProjection := "--format=json(" + googleInstanceReadbackFields + ")"
	scriptResponse(t, state.SDK, "compute_instances_describe_"+target.Instance.ID+"."+backupHash([]byte(googleProjection)), string(growthLoginVMFixture(t, source)), 0)
	for i, id := range []ComputeIdentity{target.Boot.ComputeIdentity, target.Data.ComputeIdentity} {
		capacity := source.boot
		if i == 1 {
			capacity = source.data
		}
		disk := hostDiskWire{compute(id, "READY", "disks"), []string{base + hostComputePath(target, "instances", target.Instance.Name)}}
		var wire map[string]any
		if json.Unmarshal(growthSourceJSON(t, disk), &wire) != nil {
			t.Fatal("disk")
		}
		wire["sizeGb"], wire["type"] = strconv.FormatInt(capacity.SizeGiB, 10), base+"projects/"+target.Project+"/zones/"+target.Zone+"/diskTypes/"+capacity.Type
		scriptResponse(t, state.SDK, "compute_disks_describe_"+id.ID, string(growthSourceJSON(t, wire)), 0)
	}
}

func TestDeploymentDiskGrowthPublicReviewThroughSDK(t *testing.T) {
	f := growthReviewFixture(t)
	c, _, path := growthControllerStorageSDK(t, f)
	u := growthControllerCostSDK(t, f, path)
	growthControllerRecoverySDK(t, f, path)
	growthControllerProtectionSDK(t, f, path)
	growthControllerCapacitySDK(t, f, path)
	source := f.basis.source
	workload := growthSourceJSON(t, growthWorkloadInput{"DiskGrowthWorkloadInputV1", source.inputs.Account, source.inputs.Project, source.approval.Scope().OperationID, f.month, u})
	proposal, err := c.ReviewDiskGrowth(context.Background(), DiskGrowthPreviewOptions{Directory: source.directory, Account: source.inputs.Account, Project: source.inputs.Project, ApplyOperationID: source.approval.Scope().OperationID, RecoveryOperationID: f.basis.recovery.review.OperationID, OperationID: f.operation, NewSizeGiB: f.next, WorkloadJSON: workload})
	if err != nil {
		diagnoseGrowthPreview(t, c, f, u)
		t.Fatal("public growth review", err)
	}
	digest, err := proposal.value.review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	approval, err := control.PrepareDiskGrowthApproval(proposal.JSON(), f.operation, source.inputs.Account, digest, proposal.value.review.Environment, c.clock().UTC())
	if err != nil {
		t.Fatal("public review cannot be approved", err)
	}
	if _, err := approvedGrowthWorkload(f.basis, approval, proposal.CurrentForecastJSON(), proposal.IncrementForecastJSON(), c.clock().UTC()); err != nil {
		t.Fatal("public review does not bind execution inputs", err)
	}
	login, err := c.readDiskGrowthLogin(context.Background(), f.basis, approval)
	if err != nil || !login.matches(f.basis, approval, c.clock().UTC()) {
		t.Fatal("original VM login checks", err)
	}
	// Cross the public execution boundary with the actual reviewed approval.
	// Neither missing nor changed forecasts may acquire environment ownership.
	for _, test := range []struct {
		name               string
		current, increment []byte
	}{
		{"missing-current", nil, proposal.IncrementForecastJSON()},
		{"missing-increment", proposal.CurrentForecastJSON(), nil},
		{"changed-current", append(proposal.CurrentForecastJSON(), []byte("{}")...), proposal.IncrementForecastJSON()},
		{"changed-increment", proposal.CurrentForecastJSON(), append(proposal.IncrementForecastJSON(), []byte("{}")...)},
	} {
		t.Run(test.name, func(t *testing.T) {
			holder := control.BootstrapHolderV1{Account: approval.Scope().Account, WorkstationID: "ws-" + strings.Repeat("3", 32), Hostname: "worker.example.invalid", PID: 4242, SessionID: strings.Repeat("1", 32)}
			result, err := c.GrowDeploymentDisk(context.Background(), DeploymentDiskGrowthOptions{Approval: approval, Directory: source.directory, CurrentForecast: test.current, IncrementForecast: test.increment, Holder: holder, Version: "v0.0.0-test"})
			if err == nil || result.Released || result.ResizeSHA256 != "" || result.FilesystemSHA256 != "" {
				t.Fatal("unapproved forecasts reached growth", err)
			}
		})
	}
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil || len(state.Events) != 0 {
		t.Fatal("public review mutated provider", err)
	}
}
