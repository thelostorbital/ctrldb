// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func maintenanceBootID(id string) bool {
	return len(id) == 36 && id[8] == '-' && id[13] == '-' && id[18] == '-' && id[23] == '-' &&
		len(strings.ReplaceAll(id, "-", "")) == 32 &&
		strings.Trim(strings.ReplaceAll(id, "-", ""), "0123456789abcdef") == "" &&
		strings.Trim(id, "0-") != ""
}

func validMaintenanceResumeBegun(r hostoperation.MaintenanceResumeBegun, operation, request, authorization string) bool {
	return r.Schema == "HostMaintenanceResumeBegunV1" && r.OperationID == operation &&
		maintenanceNonzeroHash(request) && r.RequestSHA256 == request &&
		maintenanceNonzeroHash(authorization) && r.AuthorizationSHA256 == authorization &&
		maintenanceBootID(r.BootID) && maintenanceBootID(r.StoppedBootID) && r.BootID != r.StoppedBootID &&
		maintenanceNonzeroHash(r.StopSealSHA256) && maintenanceNonzeroHash(r.IntentSHA256)
}

// Historical stop receipts must already have been validated and retained by
// the live preparation controller. Their expired deadlines are not renewed.
// These checks bind new evidence; they do not certify provider effects alone.
func validMaintenanceEngineResumed(r hostoperation.MaintenanceEngineResumed, begun hostoperation.MaintenanceResumeBegun,
	files host.EngineFiles, stopped hostoperation.MaintenanceEngineStopped, started, now, deadline time.Time) bool {
	if !iamValidUTC(started) || !iamValidUTC(now) || !iamValidUTC(deadline) || !now.Before(deadline) ||
		r.Schema != "HostMaintenanceEngineResumedV1" || r.OperationID != begun.OperationID ||
		r.BootID != begun.BootID || r.AuthorizationSHA256 != begun.AuthorizationSHA256 ||
		r.EngineSHA256 != files.SHA256() || !maintenanceNonzeroHash(r.BootJournalSHA256) ||
		!maintenanceTimeBetween(r.ObservedAt, started, now) || len(r.Loaded) != 2 || len(r.Started) != 2 ||
		stopped.Schema != "HostMaintenanceEngineStoppedV1" || stopped.OperationID != r.OperationID || len(stopped.Units) != 2 {
		return false
	}
	previous := started
	for index, unit := range []string{files.ContainerdUnitName(), files.UnitName()} {
		load := r.Loaded[index]
		if !load.ValidFor(files) || load.Unit != unit || !load.Referenced || !load.SettingsVerified ||
			load.Manager != r.Loaded[0].Manager || !maintenanceTimeBetween(load.ObservedAt, previous, r.ObservedAt) {
			return false
		}
		previous = load.ObservedAt
	}
	for index, unit := range []string{files.ContainerdUnitName(), files.UnitName()} {
		start, prior := r.Started[index], stopped.Units[1-index]
		if prior.Unit != unit || prior.EngineSHA256 != files.SHA256() || !prior.StoppedVerified ||
			start.Schema != "HostUnitStartV1" || start.Unit != unit || start.EngineSHA256 != files.SHA256() ||
			start.Manager != r.Loaded[index].Manager || start.JobID == 0 ||
			start.JobPath != "/org/freedesktop/systemd1/job/"+strconv.FormatUint(uint64(start.JobID), 10) ||
			start.Result != "done" || !start.RunningVerified || start.MainPID <= 1 ||
			len(start.InvocationID) != 32 || strings.Trim(start.InvocationID, "0123456789abcdef") != "" ||
			strings.Trim(start.InvocationID, "0") == "" || start.InvocationID == prior.OriginalInvocation ||
			!maintenanceTimeBetween(start.ObservedAt, previous, r.ObservedAt) {
			return false
		}
		previous = start.ObservedAt
	}
	return r.Started[0].JobID != r.Started[1].JobID && r.Started[0].MainPID != r.Started[1].MainPID &&
		r.Started[0].InvocationID != r.Started[1].InvocationID
}

func validMaintenanceServicesResumed(receipts [2]hostdocker.ServiceResumedReceipt, engine hostoperation.MaintenanceEngineResumed,
	stopped hostoperation.MaintenanceServicesStopped, started, now, deadline time.Time) bool {
	if !iamValidUTC(started) || !iamValidUTC(now) || !iamValidUTC(deadline) || !now.Before(deadline) ||
		len(engine.Started) != 2 || engine.Started[1].MainPID <= 1 ||
		stopped.OperationID != engine.OperationID || stopped.Schema != "HostMaintenanceServicesStoppedV1" {
		return false
	}
	previous := started
	if engine.ObservedAt.After(previous) {
		previous = engine.ObservedAt
	}
	for index, prior := range []hostdocker.ServiceStoppedReceipt{stopped.MongoDB, stopped.PBM} {
		r := receipts[index]
		i, ack, running := r.Start.Intent, r.Start, r.Running
		old := prior.Signal.Intent.Running
		if r.Schema != "HostServiceResumedV1" || ack.Schema != "HostServiceResumeV1" ||
			i.Schema != "HostServiceResumeIntentV1" || i.Stopped != prior || i.DaemonPID != engine.Started[1].MainPID ||
			!iamValidUTC(i.ExpiresAt) || i.ExpiresAt.Nanosecond() != 0 || i.ExpiresAt.After(deadline) || !now.Before(i.ExpiresAt) ||
			!maintenanceTimeBetween(i.ObservedAt, previous, ack.AcknowledgedAt) ||
			!maintenanceTimeBetween(ack.AcknowledgedAt, i.ObservedAt, running.ObservedAt) ||
			running.Schema != old.Schema || running.Creation != old.Creation || running.ProviderCreatedAt != old.ProviderCreatedAt ||
			running.PID <= 1 || !running.ProviderStartedAt.After(prior.ProviderFinishedAt) ||
			!maintenanceTimeBetween(running.ProviderStartedAt, i.ObservedAt, ack.AcknowledgedAt) ||
			!maintenanceTimeBetween(running.ObservedAt, ack.AcknowledgedAt, now) {
			return false
		}
		previous = running.ObservedAt
	}
	return receipts[0].Running.Creation.ContainerID != receipts[1].Running.Creation.ContainerID &&
		receipts[0].Running.PID != receipts[1].Running.PID
}
