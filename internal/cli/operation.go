// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/gcp"
)

func (run *invocation) operationInspect(args []string) int {
	set := newFlagSet("operation inspect", run.stderr)
	state := set.String("state-dir", "", "existing private operation records directory")
	operation := set.String("operation", "", "exact operation ID to inspect")
	asJSON := set.Bool("json", false, "emit OperationInspectionV1 JSON")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *state == "" || *operation == "" {
		run.errorf("operation inspect requires --state-dir and --operation")
		return ExitUsage
	}
	directory, err := control.NewStateDirectory(*state)
	if err != nil {
		run.errorf("%v", err)
		return ExitPreconditionFailed
	}
	now, err := run.sampleTime(time.Time{})
	if err != nil {
		run.errorf("%v", err)
		return ExitPreconditionFailed
	}
	ctx, cancel := context.WithTimeout(run.environment.Context, time.Minute)
	defer cancel()
	report, err := gcp.InspectOperation(ctx, directory, *operation, now)
	_, clockErr := run.sampleTime(now)
	if err != nil || clockErr != nil || ctx.Err() != nil {
		run.errorf("operation inspection refused: preserve records and investigate changed or unreadable evidence")
		return ExitPreconditionFailed
	}
	code := ExitPartial
	switch report.State {
	case "invalid-evidence":
		code = ExitPreconditionFailed
	case "historical-terminal-recorded":
		code = ExitOK
		if report.RecordedOutcome == "failed-cleaned" {
			code = ExitVerificationFailed
		}
	}
	if *asJSON {
		if output := run.writeJSON(report); output != ExitOK {
			return output
		}
		return code
	}
	run.outputf("Operation %s: %s", report.OperationID, report.State)
	run.outputf("Historical approval: %s; workflow %s; project %s; environment %s", report.ApprovalState, report.WorkflowID, report.Project, report.Environment)
	if report.RecordedOutcome != "" {
		run.outputf("Recorded outcome: %s", report.RecordedOutcome)
	}
	for _, record := range report.Records {
		run.outputf("  %s: %s; %d bytes; SHA256 %s", record.Name, record.JSONState, record.Bytes, record.SHA256)
	}
	run.outputf("Unattributed records: %d; ignored entries: %d", report.UnattributedRecords, report.IgnoredEntries)
	for _, gap := range report.Gaps {
		run.outputf("  %s", gap)
	}
	return code
}
