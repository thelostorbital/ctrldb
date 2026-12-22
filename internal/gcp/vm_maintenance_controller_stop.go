// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

// The authenticated host verifies original container creation and clean exits.
// The controller additionally binds that response to this operation, recovery
// boundary, configured stack and command time before permitting engine stop.
// The provider check admits PBM's stop signal, which must be acknowledged
// before it expires; MongoDB's signal follows PBM's clean exit and the host's
// own owner, paused-PITR and engine rechecks. Both stops end at most
// hostoperation.MaxMaintenanceServiceExitWait after the check, within the
// signed request (owner decisions 2026-12-20 and 2026-12-22: live attempts
// 171, 176 and 177 ran out of the one-minute check).
func (s *maintenanceControllerSession) stopServices(until time.Time) error {
	if s == nil {
		return s.refuseReceiptCommand()
	}
	s.mu.Lock()
	if !s.current() || s.providerBoundary == nil || s.routeBytes == nil || s.servicesStopped != nil ||
		!s.providerBoundary.ValidAt(s.last) || !s.routeBytes.ValidAt(s.last) || !maintenanceNonzeroHash(s.providerJournalSHA256) {
		s.failed = true
		s.mu.Unlock()
		return s.refuseAt("stop services > recovery evidence not current")
	}
	c := s.history.basis.boot.grant.Configuration()
	layout, err := hostlayout.New(c.StackDirectory, c.DataMount)
	request, started, operation, journal := s.request.SHA256(), s.last, s.approval.Scope().OperationID, s.providerJournalSHA256
	signalBy := s.providerBoundary.ValidUntil
	deadline := signalBy.Add(hostoperation.MaxMaintenanceServiceExitWait)
	if s.routeBytes.ValidUntil.Before(deadline) {
		deadline = s.routeBytes.ValidUntil
	}
	s.mu.Unlock()
	if err != nil {
		return s.refuseReceiptCommand()
	}
	if deadline.Before(until) {
		until = deadline
	}
	deadline = until
	_, err = s.exchange("stop-services", nil, until, func(ctx context.Context, result hostoperation.MaintenanceCommandResult) error {
		var receipt hostoperation.MaintenanceServicesStopped
		if ctx.Err() != nil || s.request.SHA256() != request || !canonicalGrowthRecord(result.Receipt, &receipt) ||
			!validMaintenanceServicesStopped(receipt, operation, journal, layout.StackName(), started, result.CompletedAt, signalBy, deadline) ||
			!validMaintenanceServicesStopped(receipt, operation, journal, layout.StackName(), started, s.clock().UTC(), signalBy, deadline) {
			return errVMMaintenanceSession
		}
		s.servicesStopped = &receipt
		return nil
	})
	return err
}

func (s *maintenanceControllerSession) stopEngine(until time.Time) error {
	if s == nil {
		return s.refuseReceiptCommand()
	}
	s.mu.Lock()
	if !s.current() || s.servicesStopped == nil || s.providerBoundary == nil || s.engineBoundary == nil || s.routeBytes == nil || s.engineStopped != nil ||
		!s.engineBoundary.ValidAt(s.last) || !s.routeBytes.ValidAt(s.last) {
		s.failed = true
		s.mu.Unlock()
		return s.refuseAt("stop engine > recovery evidence not current")
	}
	c := s.history.basis.boot.grant.Configuration()
	layout, err := hostlayout.New(c.StackDirectory, c.DataMount)
	request, started, operation := s.request.SHA256(), s.last, s.approval.Scope().OperationID
	services := *s.servicesStopped
	// The engine stop's own provider check bounds it; the services' clean-exit
	// capabilities may already have expired, and the host rechecks that both
	// stopped incarnations are unchanged before and during the stop.
	deadline := s.engineBoundary.ValidUntil
	if s.routeBytes.ValidUntil.Before(deadline) {
		deadline = s.routeBytes.ValidUntil
	}
	s.mu.Unlock()
	if err != nil || !started.Before(deadline) {
		return s.refuseReceiptCommand()
	}
	files, err := host.RenderEngine(layout)
	if err != nil || files.SHA256() != c.EngineSHA256 {
		return s.refuseReceiptCommand()
	}
	if deadline.Before(until) {
		until = deadline
	}
	_, err = s.exchange("stop-engine", nil, until, func(ctx context.Context, result hostoperation.MaintenanceCommandResult) error {
		var receipt hostoperation.MaintenanceEngineStopped
		if ctx.Err() != nil || s.request.SHA256() != request || !canonicalGrowthRecord(result.Receipt, &receipt) ||
			!validMaintenanceEngineStopped(receipt, operation, files, services, started, result.CompletedAt, deadline) ||
			!validMaintenanceEngineStopped(receipt, operation, files, services, started, s.clock().UTC(), deadline) {
			return errVMMaintenanceSession
		}
		s.engineStopped = &receipt
		return nil
	})
	return err
}

// verifyProviderForEngineStop runs the engine stop's own fresh provider check
// once both services have stopped (owner decision 2026-12-20, like each VM
// power change since 5 Dec) and journals it before stop-engine is sent. The
// signed request is renewed while it reads; the host stream stays open.
func (s *maintenanceControllerSession) verifyProviderForEngineStop(c *ReadClient, owner *control.DeploymentOwnership, running, retained []byte) error {
	if s == nil || c == nil || c.boundary == nil || c.clock == nil || owner == nil {
		return s.refuseReceiptCommand()
	}
	s.mu.Lock()
	if !s.current() || s.servicesStopped == nil || s.engineStopped != nil || s.engineBoundary != nil {
		s.failed = true
		s.mu.Unlock()
		return s.refuseAt("provider check before engine stop > session")
	}
	h, entered := s.history, s.last
	s.mu.Unlock()
	var boundary vmmaintenance.ProviderBoundary
	var boundaryErr error
	if err := s.whileRenewing(owner, func() error {
		boundary, boundaryErr = c.inspectOriginalVMMaintenanceProviderBoundaryBefore(s.ctx, h, s.approval, running, retained, false, func() error {
			return s.refreshRestartWithin(owner, restartBeforeVMReadAllowance)
		})
		return boundaryErr
	}); err != nil {
		return s.refuseAt("provider check before engine stop", boundaryErr)
	}
	s.mu.Lock()
	recorded := s.current() && !boundary.ObservedAt.Before(entered) &&
		boundary.Matches(h.digest, s.approval.Scope().EnvelopeSHA256, h.review.RecoverySHA256, s.last)
	if recorded {
		_, exists := s.journal.records["provider-engine-stop-boundary"]
		recorded = !exists && s.journal.write("provider-engine-stop-boundary", boundary) == nil
	}
	if !recorded {
		s.failed = true
		s.mu.Unlock()
		return s.refuseAt("provider check before engine stop > record")
	}
	copy := boundary
	s.engineBoundary = &copy
	s.mu.Unlock()
	return nil
}

func maintenanceNonzeroHash(value string) bool {
	return storageSHA256Pattern.MatchString(value) && value != strings.Repeat("0", 64)
}

func maintenanceTimeBetween(value, from, to time.Time) bool {
	return iamValidUTC(value) && !value.Before(from) && !value.After(to)
}

func validMaintenanceServiceStopped(r hostdocker.ServiceStoppedReceipt, kind, name string, started, now, signalBy, deadline time.Time) bool {
	i, running := r.Signal.Intent, r.Signal.Intent.Running
	creation := running.Creation
	prefix, signal := "HostMongo", "SIGTERM"
	if kind == "pbm" {
		prefix, signal = "HostPBM", "SIGINT"
	}
	return r.Schema == "HostServiceStoppedV1" && r.Signal.Schema == "HostServiceStopSignalV1" &&
		i.Schema == "HostServiceStopIntentV1" && i.Service == kind && i.Signal == signal && i.DaemonPID > 1 &&
		iamValidUTC(i.ExpiresAt) && i.ExpiresAt.Nanosecond() == 0 && !i.ExpiresAt.After(deadline) && now.Before(i.ExpiresAt) &&
		running.Schema == prefix+"ServiceRunningV1" && running.PID > 1 && creation.Schema == prefix+"ServiceCreationV1" &&
		creation.Name == name && creation.Warnings == 0 && creation.DaemonID != "" &&
		maintenanceNonzeroHash(creation.ContainerID) && maintenanceNonzeroHash(creation.ServiceSHA256) &&
		maintenanceTimeBetween(running.ProviderCreatedAt, time.Time{}, creation.ObservedAt) &&
		maintenanceTimeBetween(creation.ObservedAt, running.ProviderCreatedAt, running.ObservedAt) &&
		maintenanceTimeBetween(running.ProviderStartedAt, running.ProviderCreatedAt, running.ObservedAt) &&
		maintenanceTimeBetween(running.ObservedAt, started, r.Signal.AcknowledgedAt) &&
		maintenanceTimeBetween(r.Signal.AcknowledgedAt, running.ObservedAt, r.ObservedAt) && r.Signal.AcknowledgedAt.Before(signalBy) &&
		maintenanceTimeBetween(r.ProviderFinishedAt, running.ObservedAt, r.ObservedAt) &&
		maintenanceTimeBetween(r.ObservedAt, started, now)
}

func validMaintenanceServicesStopped(r hostoperation.MaintenanceServicesStopped, operation, journal, stack string, started, now, signalBy, deadline time.Time) bool {
	return iamValidUTC(started) && iamValidUTC(now) && now.Before(deadline) &&
		r.Schema == "HostMaintenanceServicesStoppedV1" && r.OperationID == operation && r.ProviderBoundarySHA256 == journal &&
		maintenanceTimeBetween(r.ObservedAt, started, now) &&
		now.Before(r.PBM.Signal.Intent.ExpiresAt) && now.Before(r.MongoDB.Signal.Intent.ExpiresAt) &&
		validMaintenanceServiceStopped(r.PBM, "pbm", stack+"-pbm", started, r.ObservedAt, signalBy, deadline) &&
		validMaintenanceServiceStopped(r.MongoDB, "mongodb", stack+"-mongod", started, r.ObservedAt, deadline, deadline) &&
		!r.MongoDB.Signal.AcknowledgedAt.Before(r.PBM.ObservedAt) &&
		r.PBM.Signal.Intent.Running.Creation.ContainerID != r.MongoDB.Signal.Intent.Running.Creation.ContainerID &&
		r.PBM.Signal.Intent.Running.Creation.DaemonID == r.MongoDB.Signal.Intent.Running.Creation.DaemonID &&
		r.PBM.Signal.Intent.DaemonPID == r.MongoDB.Signal.Intent.DaemonPID
}

func validMaintenanceEngineStopped(r hostoperation.MaintenanceEngineStopped, operation string, files host.EngineFiles, services hostoperation.MaintenanceServicesStopped, started, now, deadline time.Time) bool {
	if !iamValidUTC(started) || !iamValidUTC(now) || !now.Before(deadline) || r.Schema != "HostMaintenanceEngineStoppedV1" || r.OperationID != operation ||
		!maintenanceNonzeroHash(r.JournalSHA256) || len(r.Units) != 2 || !maintenanceTimeBetween(r.ObservedAt, started, now) {
		return false
	}
	previous := started
	for index, name := range []string{files.UnitName(), files.ContainerdUnitName()} {
		u := r.Units[index]
		if u.Schema != "HostUnitStopV1" || u.EngineSHA256 != files.SHA256() || u.Unit != name || u.Manager == "" || u.Manager != r.Units[0].Manager ||
			u.OriginalPID <= 1 || len(u.OriginalInvocation) != 32 || strings.Trim(u.OriginalInvocation, "0123456789abcdef") != "" || strings.Trim(u.OriginalInvocation, "0") == "" ||
			u.JobID == 0 || u.JobPath != "/org/freedesktop/systemd1/job/"+strconv.FormatUint(uint64(u.JobID), 10) || u.Result != "done" || !u.StoppedVerified ||
			!maintenanceTimeBetween(u.ObservedAt, previous, r.ObservedAt) {
			return false
		}
		previous = u.ObservedAt
	}
	return r.Units[0].OriginalPID == services.PBM.Signal.Intent.DaemonPID &&
		r.Units[0].OriginalPID != r.Units[1].OriginalPID && r.Units[0].JobID != r.Units[1].JobID
}

// finishStoppedHost closes only the authenticated host protocol. Its completion
// is not a provider stop receipt and does not release the maintenance fence.
func (s *maintenanceControllerSession) finishStoppedHost(until time.Time) error {
	if s == nil {
		return s.refuseReceiptCommand()
	}
	s.mu.Lock()
	if !s.current() || s.engineStopped == nil || s.servicesStopped == nil {
		s.failed = true
		s.mu.Unlock()
		return s.refuseReceiptCommand()
	}
	s.mu.Unlock()
	_, err := s.exchange("finish", nil, until, nil)
	return err
}
