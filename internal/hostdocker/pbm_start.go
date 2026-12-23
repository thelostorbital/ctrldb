// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// PBMServiceAuthority must prove completed initialization and original job
// cleanup, current claim/host custody and the original staged private inputs.
// Its callbacks cannot issue requests on this engine connection.
type PBMServiceAuthority interface {
	BeforePBMCreate(context.Context, PBMService, string) error
	RecordPBMCreated(context.Context, ServiceCreationReceipt) error
	BeforePBMStart(context.Context, ServiceCreationReceipt, time.Time) error
	RecordPBMStarted(context.Context, ServiceStartReceipt) error
	RecordPBMRunning(context.Context, ServiceRunningReceipt) error
}

type StartedPBMService struct {
	gateway *JobGateway
	service PBMService
	started ServiceStartReceipt
	running ServiceRunningReceipt
}

func (s StartedPBMService) Receipt() ServiceRunningReceipt { return s.running }

type PBMServiceEvidenceError struct{ receipt ServiceCreationReceipt }

func (e *PBMServiceEvidenceError) Error() string {
	return "PBM service outcome requires investigation; preserve host claim"
}
func (e *PBMServiceEvidenceError) Receipt() ServiceCreationReceipt { return e.receipt }

// StartPBM exposes no HTTP route or backend connection to callers. It performs
// one fixed service creation/start only after every bound job was removed.
// The original gateway gate and live guard remain in force throughout; failure
// fences further requests and never retries or compensates by deleting state.
func (g *JobGateway) StartPBM(ctx context.Context, service PBMService, authority PBMServiceAuthority) (StartedPBMService, error) {
	if ctx == nil || g == nil || g.state == nil || g.state.backend == nil || g.state.beforeForward == nil || authority == nil || service.digest == "" {
		return StartedPBMService{}, errEngine
	}
	ctx, cancel := context.WithDeadline(ctx, service.request.ExpiresAt)
	defer cancel()
	select {
	case g.state.gate <- struct{}{}:
		defer func() { <-g.state.gate }()
	case <-ctx.Done():
		return StartedPBMService{}, errEngine
	}
	if g.state.failed || g.state.pbmAttempted || len(g.state.jobs) != 3 || len(g.state.baseline) != 1 || !time.Now().Before(service.request.ExpiresAt) {
		return StartedPBMService{}, errEngine
	}
	for _, j := range g.state.jobs {
		r := j.job.request
		if !j.createTried || !j.startTried || !j.removed || r.Layout != service.request.Layout || r.ClaimSHA256 != service.request.ClaimSHA256 || r.BundleSHA256 != service.request.BundleSHA256 || r.OperationID != service.request.OperationID || !r.ExpiresAt.Equal(service.request.ExpiresAt) {
			return StartedPBMService{}, errEngine
		}
	}
	g.state.pbmAttempted = true
	good := false
	defer func() {
		if !good {
			g.state.failed = true
			g.state.backend.Close()
		}
	}()
	if !g.checkForward(ctx) {
		return StartedPBMService{}, errEngine
	}
	namespace, err := g.state.backend.get(ctx, api+"/containers/json?all=true")
	current := map[string]bool{}
	reserved := map[string]*gatewayJob{service.name: {}}
	if err != nil || verifyNamespace(namespace, reserved, current) != nil || len(current) != len(g.state.baseline) {
		return StartedPBMService{}, errEngine
	}
	for id := range current {
		if !g.state.baseline[id] {
			return StartedPBMService{}, errEngine
		}
	}
	query := url.Values{"name": {service.name}, "platform": {"linux/amd64"}}
	// The live guard may read this backend. Run it before exchange acquires
	// the request gate; durable authority callbacks use host-only checks.
	if !g.checkForward(ctx) {
		return StartedPBMService{}, errEngine
	}
	body, err := g.state.backend.exchange(ctx, http.MethodPost, api+"/containers/create?"+query.Encode(), service.body, http.StatusCreated, func(now context.Context) error {
		return authority.BeforePBMCreate(now, service, g.state.backend.daemonID)
	})
	if err != nil {
		return StartedPBMService{}, errEngine
	}
	obj, err := object(body, "Id Warnings")
	var id string
	if err != nil || field(obj, "Id", &id) != nil || !fullID.MatchString(id) {
		return StartedPBMService{}, errEngine
	}
	count := -1
	var warnings []string
	if field(obj, "Warnings", &warnings) == nil {
		count = len(warnings)
	}
	creation := ServiceCreationReceipt{"HostPBMServiceCreationV1", g.state.backend.daemonID, id, service.digest, service.name, walltime.Now(), count}
	evidence := &PBMServiceEvidenceError{creation}
	recordCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	err = authority.RecordPBMCreated(recordCtx, creation)
	stop()
	if err != nil || count != 0 || g.state.baseline[id] || g.state.ids[id] != nil {
		return StartedPBMService{}, evidence
	}
	if !g.checkForward(ctx) {
		return StartedPBMService{}, evidence
	}
	body, err = g.state.backend.get(ctx, api+"/containers/"+id+"/json")
	if err != nil || verifyCreatedRecipe(body, service.body, service.name, "pbm-agent", CreationReceipt{ContainerID: id, DaemonID: creation.DaemonID}) != nil {
		return StartedPBMService{}, evidence
	}
	inspection, err := parseInspect(body, id, creation.DaemonID)
	if err != nil || inspection.createdAt.After(creation.ObservedAt) {
		return StartedPBMService{}, evidence
	}
	if !g.checkForward(ctx) {
		return StartedPBMService{}, evidence
	}
	_, err = g.state.backend.exchange(ctx, http.MethodPost, api+"/containers/"+id+"/start", nil, http.StatusNoContent, func(now context.Context) error {
		return authority.BeforePBMStart(now, creation, inspection.createdAt)
	})
	if err != nil {
		return StartedPBMService{}, evidence
	}
	started := ServiceStartReceipt{"HostPBMServiceStartV1", creation, inspection.createdAt, walltime.Now(), true}
	recordCtx, stop = context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	err = authority.RecordPBMStarted(recordCtx, started)
	stop()
	if err != nil {
		return StartedPBMService{}, evidence
	}
	result := StartedPBMService{gateway: g, service: service, started: started}
	result.running, err = result.inspectLocked(ctx)
	if err != nil {
		return StartedPBMService{}, evidence
	}
	recordCtx, stop = context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	err = authority.RecordPBMRunning(recordCtx, result.running)
	stop()
	if err != nil {
		return StartedPBMService{}, evidence
	}
	good = true
	return result, nil
}

// InspectRunning verifies the original process/configuration, not a PBM
// heartbeat, usable backups, or permission to release the host claim.
func (s StartedPBMService) InspectRunning(ctx context.Context) (ServiceRunningReceipt, error) {
	if ctx == nil || s.gateway == nil || s.gateway.state == nil {
		return ServiceRunningReceipt{}, errEngine
	}
	g := s.gateway
	ctx, cancel := context.WithDeadline(ctx, s.service.request.ExpiresAt)
	defer cancel()
	select {
	case g.state.gate <- struct{}{}:
		defer func() { <-g.state.gate }()
	case <-ctx.Done():
		return ServiceRunningReceipt{}, errEngine
	}
	if g.state.failed {
		return ServiceRunningReceipt{}, errEngine
	}
	result, err := s.inspectLocked(ctx)
	if err != nil {
		g.state.failed = true
		g.state.backend.Close()
	}
	return result, err
}

func (s StartedPBMService) inspectLocked(ctx context.Context) (ServiceRunningReceipt, error) {
	g := s.gateway
	r := s.started.Creation
	if !s.started.ProviderAcknowledged || s.started.Schema != "HostPBMServiceStartV1" || !g.checkForward(ctx) {
		return ServiceRunningReceipt{}, errEngine
	}
	data, err := g.state.backend.get(ctx, api+"/containers/"+r.ContainerID+"/json")
	if err != nil || verifyContainerRecipe(data, s.service.body, s.service.name, "pbm-agent", CreationReceipt{ContainerID: r.ContainerID, DaemonID: r.DaemonID}, "running") != nil {
		return ServiceRunningReceipt{}, errEngine
	}
	obj, err := object(data, inspectKeys)
	if err != nil {
		return ServiceRunningReceipt{}, errEngine
	}
	state, err := readState(obj["State"])
	if err != nil {
		return ServiceRunningReceipt{}, errEngine
	}
	var raw string
	if field(obj, "Created", &raw) != nil {
		return ServiceRunningReceipt{}, errEngine
	}
	created, err := time.Parse(time.RFC3339Nano, raw)
	start, startErr := time.Parse(time.RFC3339Nano, state.StartedAt)
	now := walltime.Now()
	if err != nil || startErr != nil || !created.Equal(s.started.ProviderCreatedAt) || start.After(s.started.ObservedAt) || now.Before(s.started.ObservedAt) {
		return ServiceRunningReceipt{}, errEngine
	}
	if s.running.PID != 0 && (s.running.PID != state.Pid || !s.running.ProviderStartedAt.Equal(start)) {
		return ServiceRunningReceipt{}, errEngine
	}
	return ServiceRunningReceipt{"HostPBMServiceRunningV1", r, created, start, state.Pid, now}, nil
}
