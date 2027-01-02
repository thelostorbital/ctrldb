// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func plannedNetworkPreparationFixture(t *testing.T) (*ReadClient, string, provision.Plan) {
	t.Helper()
	c, sdk, request, _ := publicBootSourceClient(t)
	c.evidenceTTL = 30 * time.Second
	source, err := c.ObservePublicBootSource(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	plan := plannedSourceFixture(t, source)
	requests, err := plan.NetworkRequests(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	var body provisionedNetworkBody
	if json.Unmarshal(requests[0].Body, &body) != nil {
		t.Fatal("reviewed network")
	}
	target := networkCreateIAMTarget{"operator@example.invalid", requests[0].Project, body.Name}
	decision := networkCreateIAMFixture(t, target, "CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED")
	python := filepath.Join(t.TempDir(), "python")
	if err := os.WriteFile(python, []byte("#!/bin/sh\nprintf '%s' '"+decision+"'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "python_version": "3.13.5 (main)", "version": "560.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
	scriptResponse(t, sdk, "info", string(info), 0)
	scriptResponse(t, sdk, "compute_networks_list", "[]", 0)
	return c, sdk, plan
}

func TestPlannedNetworkPreparationBindsBothAbsenceReadsAndRequest(t *testing.T) {
	c, sdk, plan := plannedNetworkPreparationFixture(t)
	const uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	first, err := c.ObservePlannedNetworkPermissions(context.Background(), plan)
	if err != nil {
		t.Fatal(err)
	}
	var permissionReceipt struct {
		Schema       string
		FirstAbsence json.RawMessage
		FinalAbsence json.RawMessage
	}
	if json.Unmarshal(first.JSON(), &permissionReceipt) != nil || permissionReceipt.Schema != "PlannedNetworkPermissionsV2" || len(permissionReceipt.FirstAbsence) == 0 || len(permissionReceipt.FinalAbsence) == 0 {
		t.Fatal("both original absence observations not retained")
	}
	prepared, err := c.observePlannedNetworkPreparation(context.Background(), plan, uuid, fixedClock().Add(20*time.Second))
	target, raw, until := prepared.target, prepared.JSON(), prepared.validUntil
	if err != nil || !target.valid() || target.RequestID != uuid || !until.Equal(fixedClock().Add(20*time.Second)) || !validNetworkPreparationReceipt(raw, plan, target, first, fixedClock()) {
		t.Fatal("planned preparation incomplete", err)
	}
	var receipt networkPreparationReceipt
	if json.Unmarshal(raw, &receipt) != nil || receipt.PlanSHA256 == "" || receipt.Target.Project != "example-project" || !bytes.Equal(receipt.Permissions, first.JSON()) {
		t.Fatal("request or permissions missing from receipt")
	}
	raw[0] = '!'
	raw = prepared.JSON()
	if raw[0] == '!' || !validNetworkPreparationReceipt(raw, plan, target, prepared.permissions, fixedClock()) {
		t.Fatal("caller changed live preparation")
	}
	before := len(commandLog(t, sdk))
	for _, bad := range []struct {
		name   string
		change func(*networkPreparationReceipt)
	}{
		{"plan", func(r *networkPreparationReceipt) { r.PlanSHA256 = strings.Repeat("f", 64) }},
		{"uuid", func(r *networkPreparationReceipt) { r.Target.RequestID = "11111111-2222-4333-8444-555555555555" }},
		{"body", func(r *networkPreparationReceipt) { r.Target.Body = json.RawMessage(`{}`) }},
		{"permission", func(r *networkPreparationReceipt) { r.Permissions = json.RawMessage(`{}`) }},
		{"deadline", func(r *networkPreparationReceipt) { r.ValidUntil = r.ObservedAt }},
		{"extension", func(r *networkPreparationReceipt) { r.ValidUntil = r.ValidUntil.Add(time.Hour) }},
		{"schema", func(r *networkPreparationReceipt) { r.Schema = "OtherV1" }},
	} {
		t.Run(bad.name, func(t *testing.T) {
			changed := receipt
			bad.change(&changed)
			edited, _ := json.Marshal(changed)
			if validNetworkPreparationReceipt(edited, plan, target, first, fixedClock()) {
				t.Fatal("tampered receipt accepted")
			}
		})
	}
	if validNetworkPreparationReceipt(append(bytes.Clone(raw), '\n'), plan, target, first, fixedClock()) || validNetworkPreparationReceipt(raw, plan, target, first, until) {
		t.Fatal("noncanonical or expired preparation accepted")
	}
	for _, bad := range []string{"invalid", "00000000-0000-0000-0000-000000000000"} {
		if got, err := c.observePlannedNetworkPreparation(context.Background(), plan, bad, fixedClock().Add(20*time.Second)); err == nil || got.target.valid() || len(got.JSON()) != 0 || !got.validUntil.IsZero() || len(commandLog(t, sdk)) != before {
			t.Fatal("invalid UUID reached provider")
		}
	}
	for _, call := range commandLog(t, sdk) {
		if strings.Contains(call, " create ") || strings.Contains(call, " delete ") || strings.Contains(call, " update ") {
			t.Fatal("preparation mutated provider")
		}
	}
}
