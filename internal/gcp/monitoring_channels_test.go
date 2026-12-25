// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestMonitoringInventoryRequiresExactScopeAndUniqueIDs(t *testing.T) {
	target := monitoringChannelsTarget{"operator@example.invalid", "example-project", "123456789012"}
	for _, fault := range []string{"none", "empty", "project", "account", "schema", "missing list", "null list", "alias duplicate", "bad channel", "case"} {
		t.Run(fault, func(t *testing.T) {
			w := map[string]any{"schema": "MonitoringChannelsV1", "account": target.Account, "project": target.Project, "projectNumber": target.ProjectNumber, "channels": []any{channelFixture()}}
			switch fault {
			case "empty":
				w["channels"] = []any{}
			case "project":
				w["project"] = "other-project"
			case "account":
				w["account"] = "other@example.invalid"
			case "schema":
				w["schema"] = "Unknown"
			case "missing list":
				delete(w, "channels")
			case "null list":
				w["channels"] = nil
			case "alias duplicate":
				second := channelFixture()
				second["name"] = "projects/123456789012/notificationChannels/12345"
				w["channels"] = []any{channelFixture(), second}
			case "bad channel":
				w["channels"] = []any{map[string]any{"name": "invalid"}}
			case "case":
				w["Schema"] = w["schema"]
				delete(w, "schema")
			}
			raw, _ := json.Marshal(w)
			got, err := parseMonitoringChannels(raw, target)
			if fault == "none" || fault == "empty" {
				if err != nil || (fault == "none" && len(got) != 1) || (fault == "empty" && len(got) != 0) {
					t.Fatal("valid inventory rejected", err)
				}
			} else if err == nil || got != nil {
				t.Fatal("invalid inventory accepted")
			}
		})
	}
}
func TestMonitoringInventoryInvalidContextCannotDispatch(t *testing.T) {
	var client *ReadClient
	got, err := client.observeMonitoringChannels(context.Background(), monitoringChannelsTarget{})
	if err == nil || got.channels != nil {
		t.Fatal("invalid client admitted")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for name, ctx := range map[string]context.Context{"nil": nil, "canceled": canceled} {
		t.Run(name, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", time.Second)
			target := monitoringChannelsTarget{"operator@example.invalid", "example-project", "123456789012"}
			got, err := client.observeMonitoringChannels(ctx, target)
			if err == nil || got.channels != nil || !got.observedAt.IsZero() {
				t.Fatal("invalid context admitted")
			}
			if len(commandLog(t, sdk)) != 0 {
				t.Fatal("invalid context dispatched a provider command")
			}
		})
	}
}
