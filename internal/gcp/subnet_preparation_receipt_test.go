// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestPreparedSubnetReceiptBindsLivePlannedEvidence(t *testing.T) {
	for _, restore := range []bool{false, true} {
		name := "main"
		resource := "subnet"
		if restore {
			name = "restore"
			resource = "restore-subnet"
		}
		t.Run(name, func(t *testing.T) {
			f := plannedSubnetComposition(t, restore)
			target, prepared, err := f.client.observePlannedSubnetPreparation(context.Background(), f.plan, resource, f.parent, f.children, f.target.RequestID, f.at.Add(20*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := encodeSubnetPreparationReceipt(f.plan, resource, target, f.parent, f.children, prepared, f.at)
			if err != nil {
				t.Fatal(err)
			}
			round, err := parseSubnetPreparationReceipt(raw, f.plan, resource, target, f.parent, f.children, f.at)
			if err != nil || !round.validFor(target, f.at) || !bytes.Equal(round.baseline.parent, prepared.baseline.parent) || !bytes.Equal(round.baseline.routes, prepared.baseline.routes) || !bytes.Equal(round.inventory, prepared.inventory) {
				t.Fatal("live preparation not preserved", err)
			}
			var receipt subnetPreparationReceipt
			if json.Unmarshal(raw, &receipt) != nil || receipt.Schema != "DeploymentSubnetPreparationV1" || receipt.PlanSHA256 == "" || receipt.ParentResponseSHA256 == "" || receipt.ProjectNumber == "" || receipt.ValidUntil.IsZero() || len(receipt.ParentBefore.Operation) == 0 || len(receipt.ParentAfter.Network) == 0 || !bytes.Equal(receipt.ParentBefore.Network, receipt.ParentAfter.Network) || (restore && len(receipt.ParentBefore.Subnet) == 0) || (!restore && len(receipt.ParentBefore.Subnet) != 0) || (restore && receipt.MainResponseSHA256 == "") || (!restore && receipt.MainResponseSHA256 != "") {
				t.Fatal("forensic fields absent")
			}
			if _, err := parseSubnetPreparationReceipt(append(bytes.Clone(raw), '\n'), f.plan, resource, target, f.parent, f.children, f.at); err == nil {
				t.Fatal("noncanonical receipt accepted")
			}
			if _, err := parseSubnetPreparationReceipt(raw, f.plan, resource, target, f.parent, f.children, receipt.ValidUntil); err == nil {
				t.Fatal("expired receipt accepted")
			}
			changed := target
			changed.RequestID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
			if _, err := parseSubnetPreparationReceipt(raw, f.plan, resource, changed, f.parent, f.children, f.at); err == nil {
				t.Fatal("other request UUID accepted")
			}
			for _, tc := range []struct {
				name   string
				change func(*subnetPreparationReceipt)
			}{
				{"plan", func(r *subnetPreparationReceipt) {
					r.PlanSHA256 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
				}},
				{"parent response", func(r *subnetPreparationReceipt) {
					r.ParentResponseSHA256 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
				}},
				{"main response", func(r *subnetPreparationReceipt) {
					r.MainResponseSHA256 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
				}},
				{"parent id", func(r *subnetPreparationReceipt) { r.Target.NetworkID = "9001" }},
				{"routes", func(r *subnetPreparationReceipt) { r.Routes = json.RawMessage(`[]`) }},
				{"inventory", func(r *subnetPreparationReceipt) { r.Inventory = json.RawMessage(`[{}]`) }},
				{"permission", func(r *subnetPreparationReceipt) { r.Permissions = json.RawMessage(`{"create":{},"parent":{}}`) }},
				{"deadline", func(r *subnetPreparationReceipt) { r.ValidUntil = r.ObservedAt }},
				{"extended deadline", func(r *subnetPreparationReceipt) { r.ValidUntil = f.at.Add(24 * time.Hour) }},
				{"parent before operation", func(r *subnetPreparationReceipt) { r.ParentBefore.Operation = json.RawMessage(`{}`) }},
				{"parent before network", func(r *subnetPreparationReceipt) { r.ParentBefore.Network = json.RawMessage(`{}`) }},
				{"parent after network", func(r *subnetPreparationReceipt) { r.ParentAfter.Network = json.RawMessage(`{}`) }},
				{"parent project", func(r *subnetPreparationReceipt) { r.ParentBefore.ProjectNumber = "9001" }},
				{"parent deadline", func(r *subnetPreparationReceipt) { r.ParentBefore.ValidUntil = r.ParentBefore.ObservedAt }},
				{"parent order", func(r *subnetPreparationReceipt) { r.ParentAfter.ObservedAt = r.ObservedAt.Add(-time.Second) }},
				{"schema", func(r *subnetPreparationReceipt) { r.Schema = "OtherV1" }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					candidate := receipt
					tc.change(&candidate)
					edited, err := json.Marshal(candidate)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := parseSubnetPreparationReceipt(edited, f.plan, resource, target, f.parent, f.children, f.at); err == nil {
						t.Fatal("changed evidence accepted")
					}
				})
			}
			if restore {
				if _, err := parseSubnetPreparationReceipt(raw, f.plan, resource, target, f.parent, nil, f.at); err == nil {
					t.Fatal("restore without original main accepted")
				}
				wrong := append([]subnetParentAttachment(nil), f.children...)
				wrong[0].proof.projectNumber = "9001"
				if _, err := encodeSubnetPreparationReceipt(f.plan, resource, target, f.parent, wrong, prepared, f.at); err == nil {
					t.Fatal("foreign main project accepted")
				}
				wrong = append([]subnetParentAttachment(nil), f.children...)
				wrong[0].proof.operation = nil
				if _, err := parseSubnetPreparationReceipt(raw, f.plan, resource, target, f.parent, wrong, f.at); err == nil {
					t.Fatal("unverified original main accepted")
				}
			} else {
				if _, err := parseSubnetPreparationReceipt(raw, f.plan, "restore-subnet", target, f.parent, nil, f.at); err == nil {
					t.Fatal("main relabeled restore accepted")
				}
			}
			damaged := prepared
			damaged.parentBefore.network = nil
			if _, err := encodeSubnetPreparationReceipt(f.plan, resource, target, f.parent, f.children, damaged, f.at); err == nil {
				t.Fatal("missing full parent proof encoded")
			}
			damaged = prepared
			damaged.baseline.routes = []byte(`[]`)
			if _, err := encodeSubnetPreparationReceipt(f.plan, resource, target, f.parent, f.children, damaged, f.at); err == nil {
				t.Fatal("damaged live preparation encoded")
			}
		})
	}
}
