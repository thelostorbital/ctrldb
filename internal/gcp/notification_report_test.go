// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestNotificationReportOmitsDestinationsAndPreservesUnknown(t *testing.T) {
	original := monitoringChannelInventory{target: monitoringChannelsTarget{"operator@example.invalid", "example-project", "123456789012"},
		observedAt: fixedClock(), validUntil: fixedClock().Add(time.Minute), channels: []monitoringChannel{
			{name: "projects/example-project/notificationChannels/101", kind: "email", email: "private-destination@example.invalid", enabledKnown: true, enabled: false},
			{name: "projects/example-project/notificationChannels/102", kind: "email", email: "another-private@example.invalid"},
		}}
	report := notificationChannelsReport(original)
	raw, err := json.Marshal(report)
	if err != nil || strings.Contains(string(raw), "private") || strings.Contains(string(raw), "labels") || report.DeliveryVerified || report.MutationAuthorized || report.Channels[0].Enabled == nil || *report.Channels[0].Enabled || report.Channels[1].Enabled != nil || report.Channels[1].VerificationStatus != "" {
		t.Fatal("lossy or unsafe channel projection")
	}
	*report.Channels[0].Enabled = true
	report.Channels[0].Name = "changed"
	if original.channels[0].enabled || original.channels[0].name == "changed" {
		t.Fatal("report mutation changed original observation")
	}
}

func TestNotificationReportRejectsInvalidInputBeforeDiscovery(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, fault := range []string{"account", "project", "nil context", "canceled", "zero clock"} {
		t.Run(fault, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", time.Second)
			account, project := "operator@example.invalid", "example-project"
			ctx := context.Background()
			switch fault {
			case "account":
				account = ""
			case "project":
				project = ""
			case "nil context":
				ctx = nil
			case "canceled":
				ctx = canceled
			case "zero clock":
				client.clock = func() time.Time { return time.Time{} }
			}
			report, err := client.ReadNotificationChannels(ctx, account, project)
			if err == nil || report.Schema != "" || len(commandLog(t, sdk)) != 0 {
				t.Fatal("invalid input dispatched or produced report")
			}
		})
	}
}
