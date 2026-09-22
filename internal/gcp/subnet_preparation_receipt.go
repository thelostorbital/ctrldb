// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// A forensic copy of one observed planned preparation. It is deliberately not
// an approval, creation claim or reusable mutation token. The caller must keep
// the original in-memory preparation and ownership, and admit exactly one insert
// under its original fixed deadline. A saved copy only helps investigate an
// interrupted or ambiguous operation. The caller must separately retain the
// full parent before/after proof and cleanup custody before enabling dispatch.
type subnetPreparationReceipt struct {
	Schema               string                `json:"schema"`
	PlanSHA256           string                `json:"planSha256"`
	ResourceID           string                `json:"resourceId"`
	Target               sdkSubnetInsertTarget `json:"target"`
	ParentResponseSHA256 string                `json:"parentResponseSha256"`
	MainResponseSHA256   string                `json:"mainResponseSha256,omitempty"`
	ProjectNumber        string                `json:"projectNumber"`
	Parent               json.RawMessage       `json:"parent"`
	Routes               json.RawMessage       `json:"routes"`
	Permissions          json.RawMessage       `json:"permissions"`
	Inventory            json.RawMessage       `json:"inventory"`
	ObservedAt           time.Time             `json:"observedAt"`
	ValidUntil           time.Time             `json:"validUntil"`
}

func subnetReceiptSHA(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func subnetReceiptLineage(plan provision.Plan, resourceID string, target sdkSubnetInsertTarget, parent networkSubmission, children []subnetParentAttachment, at time.Time) (string, string, string, error) {
	fail := func() (string, string, string, error) { return "", "", "", errSubnetInsert }
	review, err := plan.Review(at)
	if err != nil || review.Validity != "current" || review.Account != target.Account || review.Project != target.Project || (resourceID == "subnet" && len(children) != 0) || (resourceID == "restore-subnet" && len(children) != 1) {
		return fail()
	}
	expected, _, err := subnetTargetFromPlan(plan, resourceID, parent, target.RequestID, at)
	if err != nil || subnetRouteTargetDigest(expected) != subnetRouteTargetDigest(target) {
		return fail()
	}
	if _, err := parseNetworkSubmission(parent.response, parent.target, parent.dispatchedAt, parent.receivedAt); err != nil {
		return fail()
	}
	mainHash := ""
	if len(children) == 1 {
		child := children[0].submission
		if child.target.RequestID == target.RequestID || child.receivedAt.After(at) || !children[0].proof.validUntil.After(at) {
			return fail()
		}
		if _, _, err := subnetParentAttachmentPath(children[0], parent, at); err != nil {
			return fail()
		}
		original, err := parseSubnetSubmission(child.response, child.target, child.dispatchedAt, child.receivedAt)
		if err != nil || original.operationID != child.operationID || original.subnetID != child.subnetID {
			return fail()
		}
		main, _, err := subnetTargetFromPlan(plan, "subnet", parent, child.target.RequestID, at)
		if err != nil || subnetRouteTargetDigest(main) != subnetRouteTargetDigest(child.target) {
			return fail()
		}
		mainHash = subnetReceiptSHA(child.response)
	}
	return review.DocumentSHA256, subnetReceiptSHA(parent.response), mainHash, nil
}

// Encode only a still-fresh successful live preparation, with its exact plan
// and original submission lineage. Bytes are canonical so the control journal
// can retain and compare them without reconstructing authority after a crash.
func encodeSubnetPreparationReceipt(plan provision.Plan, resourceID string, target sdkSubnetInsertTarget, parent networkSubmission, children []subnetParentAttachment, prepared subnetPreparation, at time.Time) ([]byte, error) {
	planHash, parentHash, mainHash, err := subnetReceiptLineage(plan, resourceID, target, parent, children, at)
	review, reviewErr := plan.Review(at)
	if err != nil || reviewErr != nil || !prepared.validFor(target, at) || prepared.baseline.validUntil.After(review.ExpiresAt) || (len(children) == 1 && (children[0].proof.projectNumber != prepared.baseline.projectNumber || prepared.baseline.validUntil.After(children[0].proof.validUntil))) {
		return nil, errSubnetInsert
	}
	permission, err := json.Marshal(prepared.permissions)
	if err != nil {
		return nil, errSubnetInsert
	}
	receipt := subnetPreparationReceipt{Schema: "DeploymentSubnetPreparationV1", PlanSHA256: planHash, ResourceID: resourceID, Target: target, ParentResponseSHA256: parentHash, MainResponseSHA256: mainHash, ProjectNumber: prepared.baseline.projectNumber, Parent: bytes.Clone(prepared.baseline.parent), Routes: bytes.Clone(prepared.baseline.routes), Permissions: permission, Inventory: bytes.Clone(prepared.inventory), ObservedAt: prepared.baseline.observedAt, ValidUntil: prepared.baseline.validUntil}
	raw, err := json.Marshal(receipt)
	if err != nil || len(raw) == 0 || len(raw) > 128<<10 {
		return nil, errSubnetInsert
	}
	if _, err = parseSubnetPreparationReceipt(raw, plan, resourceID, target, parent, children, at); err != nil {
		return nil, errSubnetInsert
	}
	return raw, nil
}

// Parsing checks the original plan/parent lineage, exact target, permissions,
// project inventory and route baseline. A valid receipt remains observation
// evidence only; it cannot resurrect a consumed dispatch handle or approval.
func parseSubnetPreparationReceipt(raw []byte, plan provision.Plan, resourceID string, target sdkSubnetInsertTarget, parent networkSubmission, children []subnetParentAttachment, at time.Time) (subnetPreparation, error) {
	fail := func() (subnetPreparation, error) { return subnetPreparation{}, errSubnetInsert }
	if len(raw) == 0 || len(raw) > 128<<10 {
		return fail()
	}
	var receipt subnetPreparationReceipt
	if decodeProviderJSON(raw, &receipt, false) != nil {
		return fail()
	}
	canonical, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(canonical, raw) || receipt.Schema != "DeploymentSubnetPreparationV1" || receipt.ResourceID != resourceID || subnetRouteTargetDigest(receipt.Target) != subnetRouteTargetDigest(target) {
		return fail()
	}
	planHash, parentHash, mainHash, err := subnetReceiptLineage(plan, resourceID, target, parent, children, at)
	if err != nil || receipt.PlanSHA256 != planHash || receipt.ParentResponseSHA256 != parentHash || receipt.MainResponseSHA256 != mainHash {
		return fail()
	}
	var body provisionedSubnetBody
	if json.Unmarshal(target.Body, &body) != nil {
		return fail()
	}
	permTarget := subnetPermissionsTarget{Account: target.Account, Project: target.Project, Region: target.Region, Name: body.Name, NetworkID: target.NetworkID}
	permissions, err := parseSubnetPermissions(receipt.Permissions, permTarget)
	if err != nil || !permissions.granted() {
		return fail()
	}
	inventory, err := subnetPreparationInventory(receipt.Inventory, target)
	if err != nil || !bytes.Equal(inventory, receipt.Inventory) {
		return fail()
	}
	baseline := submittedSubnetRouteBaseline{targetDigest: subnetRouteTargetDigest(target), parent: bytes.Clone(receipt.Parent), routes: bytes.Clone(receipt.Routes), projectNumber: receipt.ProjectNumber, observedAt: receipt.ObservedAt, validUntil: receipt.ValidUntil}
	prepared := subnetPreparation{baseline: baseline, permissions: permissions, inventory: inventory}
	review, reviewErr := plan.Review(at)
	if reviewErr != nil || !prepared.validFor(target, at) || prepared.baseline.validUntil.After(review.ExpiresAt) || (len(children) == 1 && (children[0].proof.projectNumber != prepared.baseline.projectNumber || prepared.baseline.validUntil.After(children[0].proof.validUntil))) {
		return fail()
	}
	return prepared, nil
}
