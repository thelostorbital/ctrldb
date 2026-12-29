// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"testing"
	"time"
)

func growthCostApprovalFixture(t *testing.T, s *diskGrowthSource, c diskGrowthCostReview, now time.Time) control.DeploymentApproval {
	t.Helper()
	original, err := s.plan.Review(approvedAt(s.approval))
	if err != nil {
		t.Fatal(err)
	}
	r := provision.DiskGrowthReview{Schema: "DiskGrowthReviewV1", Account: s.inputs.Account, Project: s.inputs.Project, ProjectNumber: s.number, Environment: original.Environment, ApplyOperationID: s.approval.Scope().OperationID, OperationID: "op-2222222222222222", ApplyApprovalSHA256: s.approval.Scope().EnvelopeSHA256, ApplyApprovedAt: approvedAt(s.approval), ApplyPlan: s.plan.JSON(), Zone: s.host.Zone, Instance: provision.DiskGrowthIdentity(s.host.Instance), BootDisk: provision.DiskGrowthIdentity(s.host.Boot.ComputeIdentity), DataDisk: provision.DiskGrowthIdentity(s.host.Data.ComputeIdentity), BootSizeGiB: s.boot.SizeGiB, BootType: s.boot.Type, DataType: s.data.Type, OldSizeGiB: s.data.SizeGiB, NewSizeGiB: s.data.SizeGiB + 25, DeviceName: s.volume.DeviceName, Stack: s.volume.Stack, MountPoint: s.volume.MountPoint, FilesystemUUID: s.volume.FilesystemUUID, OriginalVolumeSHA256: s.volumeHash, RecoveryOperationID: "op-3333333333333333", RecoverySHA256: s.volumeHash, Cost: c.cost, Irreversible: true, RecurringCharge: true, CreatedAt: now, ValidUntil: now.Add(30 * time.Second)}
	digest, err := r.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	a, err := control.PrepareDiskGrowthApproval(raw, r.OperationID, r.Account, digest, r.Environment, now)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
func TestDiskGrowthApprovedCostRequiresFreshPricesAndSameAssumptions(t *testing.T) {
	source, u, month, now := growthMonthlyWorkloadFixture(t)
	shape, catalogs := growthMonthlyCatalogFixture(t, source, u, month, now)
	old, next := source.data.SizeGiB, source.data.SizeGiB+25
	monthly, err := priceDiskGrowthMonthly(source, shape, u, catalogs, old, next, month, now)
	if err != nil {
		t.Fatal(err)
	}
	monthly = bindGrowthCostFixture(t, source, monthly, now, time.Minute)
	proposal, err := prepareDiskGrowthCostReview(source, monthly, old, next, now)
	if err != nil {
		t.Fatal(err)
	}
	approval := growthCostApprovalFixture(t, source, proposal, now)
	currentAt := now.Add(time.Second)
	fresh, err := priceDiskGrowthMonthly(source, shape, u, catalogs, old, next, month, currentAt)
	if err != nil {
		t.Fatal(err)
	}
	fresh = bindGrowthCostFixture(t, source, fresh, currentAt, time.Minute)
	got, err := compareDiskGrowthApprovedCost(source, approval, proposal.CurrentJSON(), proposal.IncrementJSON(), fresh, currentAt)
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		ExecutionAdmission string
		AssumptionsMatch   bool
		ValidUntil         time.Time
	}
	if json.Unmarshal(got, &receipt) != nil || receipt.ExecutionAdmission != "not-established" || !receipt.AssumptionsMatch || receipt.ValidUntil != approval.ValidUntil() {
		t.Fatal("comparison overclaimed admission or renewed approval")
	}
	for _, fault := range []string{"no approval", "wrong workflow", "monthly bytes", "increment bytes", "empty monthly", "empty increment", "expired approval", "future current", "zero current", "changed workload", "higher baseline", "higher increment", "source digest", "missing current secret inventory", "missing current NAT inventory"} {
		t.Run(fault, func(t *testing.T) {
			a := approval
			m, i := proposal.CurrentJSON(), proposal.IncrementJSON()
			c := fresh
			at := currentAt
			switch fault {
			case "no approval":
				a = control.DeploymentApproval{}
			case "wrong workflow":
				a = source.approval
			case "monthly bytes":
				m[0] = '!'
			case "increment bytes":
				i[0] = '!'
			case "empty monthly":
				m = nil
			case "empty increment":
				i = nil
			case "expired approval":
				at = approval.ValidUntil()
			case "future current":
				at = now
			case "zero current":
				c = diskGrowthMonthlyCost{}
			case "missing current NAT inventory":
				c.nat = nil
			case "missing current secret inventory":
				c.secrets = nil
			case "source digest":
				c.sourceSHA = ""
			case "changed workload":
				changed := u
				changed.CopyBytes++
				var e error
				c, e = priceDiskGrowthMonthly(source, shape, changed, catalogs, old, next, month, currentAt)
				if e != nil {
					t.Fatal(e)
				}
				c = bindGrowthCostFixture(t, source, c, currentAt, time.Minute)
			case "higher baseline", "higher increment":
				// Fault inject matching private receipt amounts so the approved ceiling
				// comparison is exercised separately from the integrity check.
				var wire diskGrowthMonthlyWire
				if json.Unmarshal(c.document, &wire) != nil {
					t.Fatal("fixture receipt")
				}
				if fault == "higher baseline" {
					c.baselineMicros++
					wire.BaselineMicros++
				} else {
					c.incrementMicros++
					wire.IncrementMicros++
				}
				c.totalMicros++
				wire.TotalMicros++
				c.document, _ = json.Marshal(wire)
				c.documentSHA = backupHash(c.document)
			}
			if result, e := compareDiskGrowthApprovedCost(source, a, m, i, c, at); e == nil || result != nil {
				t.Fatal("changed/expired approval comparison accepted")
			}
		})
	}
}
