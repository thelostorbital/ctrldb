// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"strings"
	"testing"
	"time"
)

type notificationReaderFunc func(context.Context, string, string) (gcp.NotificationChannelsReport, error)

func (f notificationReaderFunc) ReadNotificationChannels(ctx context.Context, account, project string) (gcp.NotificationChannelsReport, error) {
	return f(ctx, account, project)
}

func TestNotificationChannelsCLIRejectsUnverifiedReports(t *testing.T) {
	for _, fault := range []string{"none", "wrong account", "wrong project", "no number", "wrong schema", "expired", "future", "old", "wide deadline", "nil list", "delivery claim", "mutation claim", "provider error"} {
		t.Run(fault, func(t *testing.T) {
			calls := 0
			reader := notificationReaderFunc(func(ctx context.Context, account, project string) (gcp.NotificationChannelsReport, error) {
				calls++
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("unbounded discovery")
				}
				report := gcp.NotificationChannelsReport{Schema: "NotificationChannelsV1", Account: account, Project: project, ProjectNumber: "123456789012", ObservedAt: fixedNow, ValidUntil: fixedNow.Add(time.Minute), Channels: []gcp.NotificationChannelSummary{}}
				switch fault {
				case "wrong account":
					report.Account = "other@example.invalid"
				case "wrong project":
					report.Project = "other-project"
				case "no number":
					report.ProjectNumber = ""
				case "wrong schema":
					report.Schema = "Unknown"
				case "expired":
					report.ValidUntil = fixedNow
				case "future":
					report.ObservedAt = fixedNow.Add(time.Second)
				case "old":
					report.ObservedAt = fixedNow.Add(-time.Second)
				case "wide deadline":
					report.ValidUntil = fixedNow.Add(24 * time.Hour)
				case "nil list":
					report.Channels = nil
				case "delivery claim":
					report.DeliveryVerified = true
				case "mutation claim":
					report.MutationAuthorized = true
				case "provider error":
					return report, errors.New("PRIVATE_PROVIDER_DIAGNOSTIC")
				}
				return report, nil
			})
			result := runCLI(t, Providers{NotificationChannels: reader}, fixedNow, "provision", "notification-channels", "--account", fixtureAccount, "--project", "example-project", "--json")
			if calls != 1 || strings.Contains(result.stderr, "PRIVATE_PROVIDER_DIAGNOSTIC") {
				t.Fatal(calls, result)
			}
			if fault == "none" {
				var out map[string]any
				if result.code != ExitOK || json.Unmarshal([]byte(result.stdout), &out) != nil || out["deliveryVerified"] != false || out["mutationAuthorized"] != false {
					t.Fatal(result)
				}
			} else if result.code != ExitPreconditionFailed || result.stdout != "" {
				t.Fatal("unverified report displayed", result)
			}
		})
	}
}

func TestNotificationChannelsCLIRequiresExplicitScope(t *testing.T) {
	calls := 0
	reader := notificationReaderFunc(func(context.Context, string, string) (gcp.NotificationChannelsReport, error) {
		calls++
		return gcp.NotificationChannelsReport{}, nil
	})
	for _, flags := range [][]string{nil, {"--account", fixtureAccount}, {"--project", "example-project"}} {
		result := runCLI(t, Providers{NotificationChannels: reader}, fixedNow, append([]string{"provision", "notification-channels"}, flags...)...)
		if result.code != ExitUsage || calls != 0 {
			t.Fatal(result, calls)
		}
	}
}

func TestNotificationChannelsCLITextKeepsUnknownState(t *testing.T) {
	reader := notificationReaderFunc(func(_ context.Context, account, project string) (gcp.NotificationChannelsReport, error) {
		return gcp.NotificationChannelsReport{Schema: "NotificationChannelsV1", Account: account, Project: project, ProjectNumber: "123456789012", ObservedAt: fixedNow, ValidUntil: fixedNow.Add(time.Minute), Channels: []gcp.NotificationChannelSummary{{Name: "projects/example-project/notificationChannels/101", Type: "email"}}}, nil
	})
	result := runCLI(t, Providers{NotificationChannels: reader}, fixedNow, "provision", "notification-channels", "--account", fixtureAccount, "--project", "example-project")
	if result.code != ExitOK || !strings.Contains(result.stdout, "enabled=unknown verification=unspecified") || !strings.Contains(result.stdout, "Delivery is unverified") {
		t.Fatal(result)
	}
}
