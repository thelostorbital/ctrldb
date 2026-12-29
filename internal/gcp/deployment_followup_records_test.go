// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

// Produce the saved cost attachment through the real pricing and approval
// writers. A hand-written nested forecast would hide a wire-shape mismatch.
func followupRecordsFixture(t *testing.T) (control.StateDirectory, control.DeploymentApproval, string) {
	t.Helper()
	p, parts, _, at := deploymentCostPartsFixture(t, 2592000)
	cost, err := parts.Review(p, 2592000, at)
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.Review(at)
	if err != nil {
		t.Fatal(err)
	}
	a, err := control.PrepareDeploymentCostApproval(p, "op-1111111111111111", r.Account, r.Project, r.DocumentSHA256, cost, backupHash(cost), at)
	if err != nil {
		t.Fatal(err)
	}
	local, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(local, 0700) != nil {
		t.Fatal("state directory")
	}
	directory, err := control.NewStateDirectory(local)
	if err != nil {
		t.Fatal(err)
	}
	put := func(name string, value any) {
		raw, err := json.Marshal(value)
		if err != nil || os.WriteFile(filepath.Join(local, name), raw, 0600) != nil {
			t.Fatal(name)
		}
	}
	operation := a.Scope().OperationID
	gate := "deployment-storage-admission-" + operation
	put("deployment-approval-"+operation+".json", json.RawMessage(a.JSON()))
	put(gate+".deployment-terminal-result.json", DeploymentCompletion{Schema: "DeploymentCompletionV1", OperationID: operation, CompletedAt: at})
	put(gate+".dr-transfer-created.json", DeploymentDRTransfer{Schema: "DeploymentDRTransferV1"})
	put(gate+".monitoring-installed.json", DeploymentMonitoring{Schema: "DeploymentMonitoringV2", VM: "example-vm:123456789"})
	var manifest struct {
		Manifest struct {
			Spec struct {
				PBM struct{ Bucket string }
			}
		}
	}
	if json.Unmarshal(p.JSON(), &manifest) != nil || manifest.Manifest.Spec.PBM.Bucket == "" {
		t.Fatal("manifest backup bucket")
	}
	put("deployment-host-enrollment-"+operation+".guest.json", hosttransport.GuestIdentity{Hostname: "example-vm", Instance: "example-vm"})
	put("deployment-backup-"+operation+"-backup.verified.json", struct {
		Schema string
		Proof  any
	}{"DeploymentBackupVerifiedV1", struct {
		Result struct{ Bucket control.BucketDescriptor }
	}{struct{ Bucket control.BucketDescriptor }{control.BucketDescriptor{Identity: control.BucketIdentity{Name: manifest.Manifest.Spec.PBM.Bucket}, Generation: 123}}}})
	var header struct{ ProjectNumber string }
	if json.Unmarshal(cost, &header) != nil || header.ProjectNumber == "" {
		t.Fatal("real cost writer omitted project number")
	}
	return directory, a, header.ProjectNumber
}

func TestFollowupReadersUseTheSavedCostAttachmentShape(t *testing.T) {
	directory, approval, number := followupRecordsFixture(t)
	verified, err := readVerifyRecords(directory, approval.Scope().OperationID)
	if err != nil || verified.number != number {
		t.Fatal("verification lost the reviewed project identity", verified.number, err)
	}
	restore, err := readRestoreSource(directory, approval.Scope().OperationID)
	if err != nil || restore.number != number {
		t.Fatal("restore lost the reviewed project identity", restore.number, err)
	}
	if _, err := readVerifyRecords(directory, "op-2222222222222222"); err == nil {
		t.Fatal("foreign operation verified")
	}
	if _, err := readRestoreSource(directory, "op-2222222222222222"); err == nil {
		t.Fatal("foreign operation selected for restore")
	}
}
