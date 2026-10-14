// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/gcp"
)

// RetentionReader exposes observation only; no maintenance method is available.
type RetentionReader interface {
	PreviewRetention(context.Context, gcp.RetentionOptions) (gcp.DeploymentRetention, error)
}

func (run *invocation) retentionPreview(args []string) int {
	set := newFlagSet("retention preview", run.stderr)
	state := set.String("state-dir", "", "the completed apply's private state directory")
	operation := set.String("apply-operation", "", "operation ID of the completed apply")
	executable := set.String("gcloud", "", "absolute path of the reviewed gcloud executable")
	seconds := set.Int64("forecast-seconds", 0, "explicit capacity forecast interval, 1 to 31622400 seconds")
	growth := set.Int64("new-bytes-per-bucket", -1, "explicit additional bytes held in each bucket for the entire interval; zero is allowed")
	asJSON := set.Bool("json", false, "emit DeploymentRetentionV1 JSON")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *state == "" || *operation == "" || *executable == "" || *seconds <= 0 || *seconds > 366*86400 || *growth < 0 {
		run.errorf("retention preview requires --state-dir, --apply-operation, --gcloud, --forecast-seconds (1..31622400) and --new-bytes-per-bucket (at least zero)")
		return ExitUsage
	}
	directory, err := control.NewStateDirectory(*state)
	if err != nil {
		run.errorf("state directory rejected: %v", err)
		return ExitPreconditionFailed
	}
	reader := run.providers.Retention
	if reader == nil {
		reader, err = run.readClient(*executable)
		if err != nil {
			run.errorf("%v", err)
			return ExitPreconditionFailed
		}
	}
	report, err := reader.PreviewRetention(run.environment.Context, gcp.RetentionOptions{Directory: directory, ApplyOperationID: *operation, ForecastSeconds: *seconds, NewBytesPerBucket: *growth})
	now, clockErr := run.sampleTime(report.ObservedAt)
	if err != nil || clockErr != nil || run.environment.Context.Err() != nil || report.OperationID != *operation || report.ForecastSeconds != *seconds || report.NewBytesPerBucket != *growth || !report.FreshAt(now) {
		run.errorf("retention preview refused: fresh, consistent evidence bound to the original deployment is required")
		return ExitPreconditionFailed
	}
	if *asJSON {
		return run.writeJSON(report)
	}
	run.outputf("Retention preview for %s (apply %s)", report.Environment, report.OperationID)
	run.outputf("Observed %s; valid until %s", report.ObservedAt.Format(time.RFC3339), report.ValidUntil.Format(time.RFC3339))
	run.outputf("Policy: %d daily days, %d ISO weeks, %d calendar months; restore verification maximum age %d days (not verified here)", report.Policy.DailyDays, report.Policy.WeeklyWeeks, report.Policy.MonthlyMonths, report.Policy.VerificationMaxAgeDays)
	run.outputf("Overdue for manual review: %d backups, %d backup bytes, %d PITR bytes", report.Preview.OverdueBackups, report.Preview.OverdueBackupBytes, report.Preview.OverdueChunkBytes)
	for _, b := range report.Buckets {
		run.outputf("  %s: live %d bytes; noncurrent %d bytes; observed soft-deleted %d bytes; soft-delete inventory complete: %t", b.Name, b.LiveBytes, b.NoncurrentBytes, b.SoftDeletedBytes, b.SoftDeletedComplete)
		if b.ForecastMicros == nil {
			run.outputf("    capacity forecast unavailable")
		} else {
			run.outputf("    capacity subtotal USD %.6f over %d seconds, including %d new bytes; unknown bytes excluded", float64(*b.ForecastMicros)/1e6, report.ForecastSeconds, report.NewBytesPerBucket)
		}
	}
	for _, hold := range report.Preview.Holds {
		run.outputf("  hold %s: active %t; matched backups %d; expires %s", hold.Name, hold.Active, hold.MatchedBackups, hold.Expiry)
	}
	for _, gap := range report.Preview.Gaps {
		run.outputf("  gap: %s", gap)
	}
	for _, limitation := range report.Limitations {
		run.outputf("  limitation: %s", limitation)
	}
	run.outputf("No deletion is authorized. Exit 0 means the informational preview completed.")
	return ExitOK
}
