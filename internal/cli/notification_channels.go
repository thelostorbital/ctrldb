// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

type NotificationChannelsReader interface {
	ReadNotificationChannels(context.Context, string, string) (gcp.NotificationChannelsReport, error)
}

func (run *invocation) notificationChannels(args []string) int {
	set := newFlagSet("provision notification-channels", run.stderr)
	account := set.String("account", "", "explicit authenticated account")
	project := set.String("project", "", "explicit project ID")
	executable := set.String("gcloud", "", "absolute gcloud executable path")
	asJSON := set.Bool("json", false, "emit NotificationChannelsV1 JSON without channel destinations")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *account == "" || *project == "" {
		return ExitUsage
	}
	reader := run.providers.NotificationChannels
	if reader == nil {
		var err error
		reader, err = run.readClient(*executable)
		if err != nil {
			run.errorf("%v", err)
			return ExitPreconditionFailed
		}
	}
	started := run.environment.Now().UTC()
	ctx, cancel := context.WithTimeout(run.environment.Context, observation.MaxEvidenceLifetime)
	defer cancel()
	report, err := reader.ReadNotificationChannels(ctx, *account, *project)
	if err != nil {
		run.errorf("notification channel discovery failed")
		return ExitPreconditionFailed
	}
	now, err := run.sampleTime(started)
	if err != nil || ctx.Err() != nil || report.Schema != "NotificationChannelsV1" || report.Account != *account || report.Project != *project || report.ProjectNumber == "" || report.ObservedAt.Before(started) || now.Before(report.ObservedAt) || !now.Before(report.ValidUntil) || report.ValidUntil.Sub(report.ObservedAt) > observation.MaxEvidenceLifetime || report.Channels == nil || report.DeliveryVerified || report.MutationAuthorized {
		run.errorf("notification channel report is stale or does not match the requested scope")
		return ExitPreconditionFailed
	}
	if *asJSON {
		return run.writeJSON(report)
	}
	run.outputf("Observed %d notification channels in %s:", len(report.Channels), report.Project)
	for _, channel := range report.Channels {
		enabled := "unknown"
		if channel.Enabled != nil {
			if *channel.Enabled {
				enabled = "yes"
			} else {
				enabled = "no"
			}
		}
		verification := channel.VerificationStatus
		if verification == "" {
			verification = "unspecified"
		}
		run.outputf("  %s type=%s enabled=%s verification=%s", channel.Name, channel.Type, enabled, verification)
	}
	run.outputf("Delivery is unverified. Destinations are omitted. Discovery does not authorize channel changes.")
	return ExitOK
}
