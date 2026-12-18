// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
)

type MaintenanceServicesStopped struct {
	Schema                 string                           `json:"schema"`
	OperationID            string                           `json:"operationId"`
	ProviderBoundarySHA256 string                           `json:"providerBoundarySHA256"`
	PBM                    hostdocker.ServiceStoppedReceipt `json:"pbm"`
	MongoDB                hostdocker.ServiceStoppedReceipt `json:"mongodb"`
	ObservedAt             time.Time                        `json:"observedAt"`
}

// Caller holds s.mu. Historic journal validity is separate from evidence that
// is still fresh enough to admit a new signal. A refresh may keep the same owner
// alive; it cannot extend the recovery/provider byte evidence window.
func (s *maintenanceSession) serviceStopDeadline(now time.Time) (time.Time, error) {
	if s == nil || s.failed || s.providerBoundaryFile == nil || s.routeBytesFile == nil || !s.request.fresh(now) || s.checkJournal() != nil {
		return time.Time{}, ErrMaintenanceRequest
	}
	var provider maintenanceProviderBoundaryRecord
	var route maintenanceRouteBytesRecord
	if !decodeAutomationRecord(s.providerBoundaryFile.data, &provider) || !decodeAutomationRecord(s.routeBytesFile.data, &route) ||
		!provider.Boundary.ValidAt(now) || !route.Route.ValidAt(now) || !now.Before(provider.ValidUntil) {
		return time.Time{}, ErrMaintenanceRequest
	}
	until := provider.ValidUntil
	if s.request.request.ValidUntil.Before(until) {
		until = s.request.request.ValidUntil
	}
	until = until.Truncate(time.Second)
	if !now.Before(until) {
		return time.Time{}, ErrMaintenanceRequest
	}
	return until, nil
}

// stopServices is reached only through the separately signed fixed command.
// It consumes one attempt, stops PBM before MongoDB, and requires acknowledged
// signals followed by clean exact-incarnation exits. There is no kill fallback,
// retry, restart, engine stop, VM mutation or fence release here.
func (s *maintenanceSession) stopServices(ctx context.Context) (MaintenanceServicesStopped, error) {
	fail := func() (MaintenanceServicesStopped, error) {
		if s != nil {
			s.mu.Lock()
			s.failed = true
			s.mu.Unlock()
		}
		return MaintenanceServicesStopped{}, ErrMaintenanceRequest
	}
	if s == nil || ctx == nil || ctx.Err() != nil || s.database == nil || s.native == nil || s.services == nil {
		return fail()
	}
	s.mu.Lock()
	until, err := s.serviceStopDeadline(time.Now().UTC())
	if err != nil || s.serviceStopAttempted || s.engine != nil {
		s.mu.Unlock()
		return fail()
	}
	s.serviceStopAttempted = true
	s.mu.Unlock()
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	if s.recheckPITRStopBoundary(ctx) != nil || s.revalidate(ctx) != nil || s.database.recheck(ctx) != nil {
		return fail()
	}
	c := s.native.proof.Configuration()
	layout, err := hostlayout.New(c.StackDirectory, c.DataMount)
	if err != nil {
		return fail()
	}
	files, err := host.RenderEngine(layout)
	if err != nil || files.SHA256() != c.EngineSHA256 {
		return fail()
	}
	manager, err := hostsystemd.Open(ctx)
	if err != nil {
		return fail()
	}
	engine, err := manager.InspectRunningEngine(ctx, files, s.native.runtime)
	if err != nil {
		manager.Close()
		return fail()
	}
	s.engine, s.engineFiles = engine, files
	var stops [2]hostdocker.ServiceStop
	var clients [2]*hostdocker.Client
	retained := false
	defer func() {
		if !retained {
			for _, client := range clients {
				client.Close()
			}
		}
	}()
	// Pin both live incarnations before the first signal. In particular, a
	// MongoDB restart while PBM exits must not become a newly adopted target.
	for index := range stops {
		stops[index], clients[index], err = s.prepareServiceStop(ctx, index, files, until, stops[0])
		if err != nil {
			return fail()
		}
	}
	var stopped [2]hostdocker.ServiceStoppedReceipt
	for index := range stopped {
		stopped[index], err = waitMaintenanceServiceStopped(ctx, stops[index])
		if err != nil {
			return fail()
		}
	}
	if stops[0].RecheckStopped(ctx) != nil || stops[1].RecheckStopped(ctx) != nil || s.revalidate(ctx) != nil || engine.Revalidate(ctx) != nil || ctx.Err() != nil {
		return fail()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if _, err := s.serviceStopDeadline(now); err != nil || s.serviceStopFiles[0][2] == nil || s.serviceStopFiles[1][2] == nil {
		s.failed = true
		return MaintenanceServicesStopped{}, ErrMaintenanceRequest
	}
	s.serviceStops, s.serviceStopClients = stops, clients
	retained = true
	return MaintenanceServicesStopped{"HostMaintenanceServicesStoppedV1", s.intent.OperationID, maintenanceDigest(s.providerBoundaryFile.data), stopped[0], stopped[1], now}, nil
}

func (s *maintenanceSession) prepareServiceStop(ctx context.Context, index int, files host.EngineFiles, until time.Time, previous hostdocker.ServiceStop) (hostdocker.ServiceStop, *hostdocker.Client, error) {
	fail := func() (hostdocker.ServiceStop, *hostdocker.Client, error) {
		return hostdocker.ServiceStop{}, nil, ErrMaintenanceRequest
	}
	if s.engine == nil || index < 0 || index > 1 || s.revalidate(ctx) != nil || s.engine.Revalidate(ctx) != nil {
		return fail()
	}
	client, err := s.engine.OpenEngine(ctx)
	if err != nil {
		return fail()
	}
	good := false
	defer func() {
		if !good {
			client.Close()
		}
	}()
	if client.VerifyConfiguration(ctx, files) != nil || s.revalidate(ctx) != nil || s.engine.Revalidate(ctx) != nil {
		return fail()
	}
	authority := &maintenanceServiceStopAuthority{session: s, index: index, until: until, previous: previous}
	var stop hostdocker.ServiceStop
	if index == 0 {
		stop, err = client.PreparePBMServiceStop(ctx, s.services.pbmRecipe, s.services.pbm.creation, s.services.pbm.started.ProviderCreatedAt, until, authority)
	} else {
		stop, err = client.PrepareMongoServiceStop(ctx, s.services.mongoRecipe, s.services.mongo.creation, s.services.mongo.started.ProviderCreatedAt, until, authority)
	}
	if err != nil {
		return fail()
	}
	good = true
	return stop, client, nil
}

func waitMaintenanceServiceStopped(ctx context.Context, stop hostdocker.ServiceStop) (hostdocker.ServiceStoppedReceipt, error) {
	fail := func() (hostdocker.ServiceStoppedReceipt, error) {
		return hostdocker.ServiceStoppedReceipt{}, ErrMaintenanceRequest
	}
	if _, err := stop.Signal(ctx); err != nil {
		return fail()
	}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		result, pending, err := stop.InspectStopped(ctx)
		if err != nil {
			return fail()
		}
		if !pending {
			return result, nil
		}
		select {
		case <-ctx.Done():
			return fail()
		case <-ticker.C:
		}
	}
}
