// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// ServiceStopIntent binds one fixed graceful signal to the freshly verified
// service incarnation. Authority must prove recovery, paused/drained PITR,
// automation exclusion, live host/engine custody and the reviewed maintenance
// action. Initial creation or boot authorization is not maintenance authority.
type ServiceStopIntent struct {
	Schema    string                `json:"schema"`
	Service   string                `json:"service"`
	DaemonPID uint32                `json:"daemonPID"`
	Running   ServiceRunningReceipt `json:"running"`
	Signal    string                `json:"signal"`
	ExpiresAt time.Time             `json:"expiresAt"`
}

type ServiceStopSignalReceipt struct {
	Schema         string            `json:"schema"`
	Intent         ServiceStopIntent `json:"intent"`
	AcknowledgedAt time.Time         `json:"acknowledgedAt"`
}

type ServiceStoppedReceipt struct {
	Schema             string                   `json:"schema"`
	Signal             ServiceStopSignalReceipt `json:"signal"`
	ProviderFinishedAt time.Time                `json:"providerFinishedAt"`
	ObservedAt         time.Time                `json:"observedAt"`
}

// Callbacks must persist each original outcome under continuous ownership.
// BeforeServiceStop consumes one admission; RevalidateServiceStop checks the
// intent, original private inputs, process custody and live ownership.
// RevalidateServiceStopped checks the same custody once the clean exit is
// recorded, when the expired permit to signal no longer matters. Callbacks
// cannot issue requests on this client because its request gate may be held.
type ServiceStopAuthority interface {
	BeforeServiceStop(context.Context, ServiceStopIntent) error
	RevalidateServiceStop(context.Context, ServiceStopIntent) error
	RevalidateServiceStopped(context.Context, ServiceStopIntent) error
	RecordServiceStopSignal(context.Context, ServiceStopSignalReceipt) error
	RecordServiceStopped(context.Context, ServiceStoppedReceipt) error
}

// ServiceStop is a single-use capability shared by copies. Failure never grants
// a new attempt, force-kill fallback, restart, removal or claim release.
type ServiceStop struct{ state *serviceStopState }
type serviceStopState struct {
	mu                             sync.Mutex
	client                         *Client
	body                           []byte
	name, entrypoint, kind, signal string
	running                        ServiceRunningReceipt
	until                          time.Time
	authority                      ServiceStopAuthority
	attempted, recordAttempted     bool
	acknowledged                   ServiceStopSignalReceipt
	stopped                        ServiceStoppedReceipt
}

// PrepareMongoServiceStop consumes a fresh engine connection for maintenance.
// service is the original immutable recipe; creation is original durable
// creation evidence. The host authority must independently authenticate both.
func (c *Client) PrepareMongoServiceStop(ctx context.Context, service MongoService, creation ServiceCreationReceipt, createdAt time.Time, until time.Time, authority ServiceStopAuthority) (ServiceStop, error) {
	if creation.Schema != "HostMongoServiceCreationV1" || creation.ServiceSHA256 != service.SHA256() {
		return ServiceStop{}, errEngine
	}
	return c.prepareServiceStop(ctx, service.body, service.name, "/usr/bin/mongod", "mongodb", "SIGTERM", creation, createdAt, until, authority)
}

// PreparePBMServiceStop uses SIGINT, which the pinned PBM agent handles. The
// prior PITR pause, complete drain and protected bytes are separate prerequisites
// that the maintenance authority must verify before allowing this signal.
func (c *Client) PreparePBMServiceStop(ctx context.Context, service PBMService, creation ServiceCreationReceipt, createdAt time.Time, until time.Time, authority ServiceStopAuthority) (ServiceStop, error) {
	if creation.Schema != "HostPBMServiceCreationV1" || creation.ServiceSHA256 != service.SHA256() {
		return ServiceStop{}, errEngine
	}
	return c.prepareServiceStop(ctx, service.body, service.name, "pbm-agent", "pbm", "SIGINT", creation, createdAt, until, authority)
}

func (c *Client) prepareServiceStop(ctx context.Context, body []byte, name, entrypoint, kind, signal string, creation ServiceCreationReceipt, createdAt, until time.Time, authority ServiceStopAuthority) (ServiceStop, error) {
	now := walltime.Now()
	if ctx == nil || ctx.Err() != nil || c == nil || c.done == nil || c.PeerPID() <= 1 || c.gateway != nil || c.gatewayBound == nil || c.serviceAttempted == nil || c.pullAttempted == nil || authority == nil || len(body) == 0 || creation.Name != name || !fullID.MatchString(creation.ContainerID) || !fullID.MatchString(creation.ServiceSHA256) || creation.DaemonID != c.daemonID || creation.Warnings != 0 || creation.ObservedAt.IsZero() || creation.ObservedAt.Location() != time.UTC || creation.ObservedAt.After(now) || createdAt.IsZero() || createdAt.Location() != time.UTC || createdAt.After(creation.ObservedAt) || until.Location() != time.UTC || until.Nanosecond() != 0 || !until.After(now) || until.Sub(now) > 5*time.Minute {
		return ServiceStop{}, errEngine
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	if c.reserveServiceMaintenance(ctx) != nil {
		return ServiceStop{}, errEngine
	}
	data, err := c.get(ctx, api+"/containers/"+creation.ContainerID+"/json")
	if err != nil {
		return ServiceStop{}, errEngine
	}
	current, err := readMaintenanceService(data, body, name, entrypoint, kind, creation, createdAt, walltime.Now())
	if err != nil {
		c.Close()
		return ServiceStop{}, errEngine
	}
	return ServiceStop{&serviceStopState{client: c, body: append([]byte(nil), body...), name: name, entrypoint: entrypoint, kind: kind, signal: signal, running: current, until: until, authority: authority}}, nil
}

// Share the HTTP gate with Pull so a previously admitted registry mutation
// cannot overlap maintenance reservation. The bound flag also blocks creation
// and job gateway admission, including through copied Client handles.
func (c *Client) reserveServiceMaintenance(ctx context.Context) error {
	select {
	case c.gate <- struct{}{}:
		defer func() { <-c.gate }()
	case <-ctx.Done():
		return errEngine
	case <-c.done:
		return errEngine
	}
	select {
	case <-c.done:
		return errEngine
	default:
	}
	if ctx.Err() != nil || c.serviceAttempted.Load() || c.pullAttempted.Load() != 0 || !c.gatewayBound.CompareAndSwap(false, true) {
		return errEngine
	}
	return nil
}

func readMaintenanceService(data, body []byte, name, entrypoint, kind string, creation ServiceCreationReceipt, createdAt, now time.Time) (ServiceRunningReceipt, error) {
	binding := CreationReceipt{ContainerID: creation.ContainerID, DaemonID: creation.DaemonID}
	if verifyContainerRecipeState(data, body, name, entrypoint, binding, "running", true) != nil {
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
	actualCreated, err := time.Parse(time.RFC3339Nano, raw)
	started, e := time.Parse(time.RFC3339Nano, state.StartedAt)
	if err != nil || e != nil || !actualCreated.Equal(createdAt) || started.Before(createdAt) || started.After(now) {
		return ServiceRunningReceipt{}, errEngine
	}
	schema := "HostMongoServiceRunningV1"
	if kind == "pbm" {
		schema = "HostPBMServiceRunningV1"
	}
	return ServiceRunningReceipt{schema, creation, actualCreated, started, state.Pid, now}, nil
}

// Signal sends exactly one fixed non-SIGKILL signal by the original full ID.
// Docker's acknowledgement is not an exit proof. Lost replies fence this
// capability; later matching process state cannot turn ambiguity into success.
func (s ServiceStop) Signal(ctx context.Context) (ServiceStopSignalReceipt, error) {
	if s.state == nil || ctx == nil {
		return ServiceStopSignalReceipt{}, errEngine
	}
	state := s.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.attempted {
		return ServiceStopSignalReceipt{}, errEngine
	}
	state.attempted = true
	if ctx.Err() != nil || !time.Now().Before(state.until) {
		return ServiceStopSignalReceipt{}, errEngine
	}
	ctx, cancel := context.WithDeadline(ctx, state.until)
	defer cancel()
	c := state.client
	data, err := c.get(ctx, api+"/containers/"+state.running.Creation.ContainerID+"/json")
	if err != nil {
		return ServiceStopSignalReceipt{}, errEngine
	}
	current, err := readMaintenanceService(data, state.body, state.name, state.entrypoint, state.kind, state.running.Creation, state.running.ProviderCreatedAt, walltime.Now())
	if err != nil || current.PID != state.running.PID || current.ProviderStartedAt != state.running.ProviderStartedAt {
		c.Close()
		return ServiceStopSignalReceipt{}, errEngine
	}
	intent := ServiceStopIntent{"HostServiceStopIntentV1", state.kind, c.PeerPID(), current, state.signal, state.until}
	_, err = c.exchange(ctx, http.MethodPost, api+"/containers/"+current.Creation.ContainerID+"/kill?signal="+state.signal, nil, http.StatusNoContent, func(ctx context.Context) error {
		if state.authority.BeforeServiceStop(ctx, intent) != nil || ctx.Err() != nil {
			return errEngine
		}
		return state.authority.RevalidateServiceStop(ctx, intent)
	})
	if err != nil {
		return ServiceStopSignalReceipt{}, errEngine
	}
	receipt := ServiceStopSignalReceipt{"HostServiceStopSignalV1", intent, walltime.Now()}
	recordCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	defer stop()
	if state.authority.RecordServiceStopSignal(recordCtx, receipt) != nil || ctx.Err() != nil || !time.Now().Before(state.until) {
		c.Close()
		return ServiceStopSignalReceipt{}, errEngine
	}
	state.acknowledged = receipt
	return receipt, nil
}

// InspectStopped returns pending=true only for the same still-running process.
// A clean exit must follow this capability's acknowledged signal and preserve
// exact recipe, creation/start timestamps and original container identity.
func (s ServiceStop) InspectStopped(ctx context.Context) (result ServiceStoppedReceipt, pending bool, err error) {
	fail := func() (ServiceStoppedReceipt, bool, error) { return ServiceStoppedReceipt{}, false, errEngine }
	if s.state == nil || ctx == nil {
		return fail()
	}
	state := s.state
	state.mu.Lock()
	defer state.mu.Unlock()
	defer func() {
		if err != nil {
			state.recordAttempted = true
			state.client.Close()
		}
	}()
	if !state.attempted || state.acknowledged.Schema != "HostServiceStopSignalV1" || state.recordAttempted || ctx.Err() != nil || !time.Now().Before(state.until) {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, state.until)
	defer cancel()
	intent := state.acknowledged.Intent
	if state.authority.RevalidateServiceStop(ctx, intent) != nil {
		return fail()
	}
	data, err := state.client.get(ctx, api+"/containers/"+intent.Running.Creation.ContainerID+"/json")
	if err != nil {
		return fail()
	}
	obj, err := object(data, inspectKeys)
	if err != nil {
		return fail()
	}
	observed, err := readState(obj["State"])
	if err != nil {
		return fail()
	}
	now := walltime.Now()
	if observed.Status == "running" {
		current, e := readMaintenanceService(data, state.body, state.name, state.entrypoint, state.kind, intent.Running.Creation, intent.Running.ProviderCreatedAt, now)
		if e != nil || current.PID != intent.Running.PID || current.ProviderStartedAt != intent.Running.ProviderStartedAt || state.authority.RevalidateServiceStop(ctx, intent) != nil || ctx.Err() != nil {
			return fail()
		}
		return ServiceStoppedReceipt{}, true, nil
	}
	binding := CreationReceipt{ContainerID: intent.Running.Creation.ContainerID, DaemonID: intent.Running.Creation.DaemonID}
	if verifyContainerRecipeState(data, state.body, state.name, state.entrypoint, binding, "exited", true) != nil {
		return fail()
	}
	inspection, err := parseInspect(data, binding.ContainerID, binding.DaemonID)
	if err != nil || inspection.createdAt != intent.Running.ProviderCreatedAt || inspection.startedAt != intent.Running.ProviderStartedAt || inspection.finishedAt.Before(intent.Running.ObservedAt) || inspection.finishedAt.After(now) || now.Before(state.acknowledged.AcknowledgedAt) || !now.Before(state.until) || state.authority.RevalidateServiceStop(ctx, intent) != nil || ctx.Err() != nil {
		return fail()
	}
	result = ServiceStoppedReceipt{"HostServiceStoppedV1", state.acknowledged, inspection.finishedAt, now}
	state.recordAttempted = true
	if state.authority.RecordServiceStopped(ctx, result) != nil || ctx.Err() != nil {
		return fail()
	}
	state.stopped = result
	return result, false, nil
}

// RecheckStopped proves that the original acknowledged clean exit still holds.
// It only reads; it cannot signal again or replay an outcome callback. The
// caller's context bounds it, not the used permit's expiry. Any failed recheck
// permanently invalidates this capability's fresh exit proof.
func (s ServiceStop) RecheckStopped(ctx context.Context) (err error) {
	if s.state == nil {
		return errEngine
	}
	state := s.state
	state.mu.Lock()
	defer state.mu.Unlock()
	defer func() {
		if err != nil {
			state.stopped = ServiceStoppedReceipt{}
			state.client.Close()
		}
	}()
	if ctx == nil || ctx.Err() != nil || state.stopped.Schema != "HostServiceStoppedV1" || !state.recordAttempted {
		return errEngine
	}
	intent := state.acknowledged.Intent
	if state.authority.RevalidateServiceStopped(ctx, intent) != nil {
		return errEngine
	}
	data, err := state.client.get(ctx, api+"/containers/"+intent.Running.Creation.ContainerID+"/json")
	if err != nil {
		return errEngine
	}
	binding := CreationReceipt{ContainerID: intent.Running.Creation.ContainerID, DaemonID: intent.Running.Creation.DaemonID}
	if verifyContainerRecipeState(data, state.body, state.name, state.entrypoint, binding, "exited", true) != nil {
		return errEngine
	}
	inspection, err := parseInspect(data, binding.ContainerID, binding.DaemonID)
	if err != nil || inspection.createdAt != intent.Running.ProviderCreatedAt || inspection.startedAt != intent.Running.ProviderStartedAt || inspection.finishedAt != state.stopped.ProviderFinishedAt || state.authority.RevalidateServiceStopped(ctx, intent) != nil || ctx.Err() != nil {
		return errEngine
	}
	return nil
}
