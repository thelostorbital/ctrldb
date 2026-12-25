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

// ServiceResumeIntent binds fresh maintenance authority to an original clean
// stop. A historical stop receipt alone never authorizes a start.
type ServiceResumeIntent struct {
	Schema     string                `json:"schema"`
	Stopped    ServiceStoppedReceipt `json:"stopped"`
	DaemonPID  uint32                `json:"daemonPID"`
	ObservedAt time.Time             `json:"observedAt"`
	ExpiresAt  time.Time             `json:"expiresAt"`
}

type ServiceResumeReceipt struct {
	Schema         string              `json:"schema"`
	Intent         ServiceResumeIntent `json:"intent"`
	AcknowledgedAt time.Time           `json:"acknowledgedAt"`
}

type ServiceResumedReceipt struct {
	Schema  string                `json:"schema"`
	Start   ServiceResumeReceipt  `json:"start"`
	Running ServiceRunningReceipt `json:"running"`
}

// Authority authenticates the original recipe and stop journal, current host
// and engine custody, automation exclusion, and fresh operation ownership.
// It also enforces MongoDB-before-PBM ordering and keeps PITR paused until
// separate database, TLS, recovery and protection verification completes.
// Callbacks persist original outcomes and must not call this client's HTTP API.
type ServiceResumeAuthority interface {
	BeforeServiceResume(context.Context, ServiceResumeIntent) error
	RevalidateServiceResume(context.Context, ServiceResumeIntent) error
	RecordServiceResume(context.Context, ServiceResumeReceipt) error
	RecordServiceResumed(context.Context, ServiceResumedReceipt) error
}

// ServiceResume is a single-use start of the original container, never a
// recreation. Ambiguous replies and failed records prohibit retry and release.
type ServiceResume struct{ state *serviceResumeState }
type serviceResumeState struct {
	mu                     sync.Mutex
	client                 *Client
	body                   []byte
	name, entrypoint, kind string
	stopped                ServiceStoppedReceipt
	until                  time.Time
	authority              ServiceResumeAuthority
	attempted, observed    bool
	acknowledged           ServiceResumeReceipt
	running                ServiceRunningReceipt
}

func (c *Client) PrepareMongoServiceResume(ctx context.Context, service MongoService, stopped ServiceStoppedReceipt, until time.Time, authority ServiceResumeAuthority) (ServiceResume, error) {
	if stopped.Signal.Intent.Running.Creation.ServiceSHA256 != service.SHA256() {
		return ServiceResume{}, errEngine
	}
	return c.prepareServiceResume(ctx, service.body, service.name, "/usr/bin/mongod", "mongodb", stopped, until, authority)
}

func (c *Client) PreparePBMServiceResume(ctx context.Context, service PBMService, stopped ServiceStoppedReceipt, until time.Time, authority ServiceResumeAuthority) (ServiceResume, error) {
	if stopped.Signal.Intent.Running.Creation.ServiceSHA256 != service.SHA256() {
		return ServiceResume{}, errEngine
	}
	return c.prepareServiceResume(ctx, service.body, service.name, "pbm-agent", "pbm", stopped, until, authority)
}

func validResumeStop(s ServiceStoppedReceipt, name, kind, daemon string, now time.Time) bool {
	i := s.Signal.Intent
	r := i.Running
	c := r.Creation
	creationSchema, runningSchema, signal := "HostMongoServiceCreationV1", "HostMongoServiceRunningV1", "SIGTERM"
	if kind == "pbm" {
		creationSchema, runningSchema, signal = "HostPBMServiceCreationV1", "HostPBMServiceRunningV1", "SIGINT"
	}
	if s.Schema != "HostServiceStoppedV1" || s.Signal.Schema != "HostServiceStopSignalV1" || i.Schema != "HostServiceStopIntentV1" || i.Service != kind || i.Signal != signal || i.DaemonPID <= 1 || r.Schema != runningSchema || r.PID <= 0 || c.Schema != creationSchema || c.Name != name || c.DaemonID != daemon || c.Warnings != 0 || !fullID.MatchString(c.ContainerID) || !fullID.MatchString(c.ServiceSHA256) {
		return false
	}
	for _, v := range []time.Time{r.ProviderCreatedAt, c.ObservedAt, r.ProviderStartedAt, r.ObservedAt, i.ExpiresAt, s.Signal.AcknowledgedAt, s.ProviderFinishedAt, s.ObservedAt} {
		if v.IsZero() || v.Location() != time.UTC {
			return false
		}
	}
	return !c.ObservedAt.Before(r.ProviderCreatedAt) && !r.ProviderStartedAt.Before(r.ProviderCreatedAt) && !r.ObservedAt.Before(c.ObservedAt) && !r.ObservedAt.Before(r.ProviderStartedAt) && !s.Signal.AcknowledgedAt.Before(r.ObservedAt) && !s.ProviderFinishedAt.Before(r.ObservedAt) && !s.ObservedAt.Before(s.Signal.AcknowledgedAt) && !s.ObservedAt.Before(s.ProviderFinishedAt) && s.ObservedAt.Before(i.ExpiresAt) && !s.ObservedAt.After(now) && i.ExpiresAt.Nanosecond() == 0
}

func (c *Client) prepareServiceResume(ctx context.Context, body []byte, name, entrypoint, kind string, stopped ServiceStoppedReceipt, until time.Time, authority ServiceResumeAuthority) (ServiceResume, error) {
	now := walltime.Now()
	if ctx == nil || ctx.Err() != nil || c == nil || c.done == nil || c.PeerPID() <= 1 || c.gateway != nil || c.gatewayBound == nil || c.serviceAttempted == nil || c.pullAttempted == nil || authority == nil || len(body) == 0 || !validResumeStop(stopped, name, kind, c.daemonID, now) || until.Location() != time.UTC || until.Nanosecond() != 0 || !until.After(now) || until.Sub(now) > 5*time.Minute {
		return ServiceResume{}, errEngine
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	if c.reserveServiceMaintenance(ctx) != nil {
		return ServiceResume{}, errEngine
	}
	s := &serviceResumeState{client: c, body: append([]byte(nil), body...), name: name, entrypoint: entrypoint, kind: kind, stopped: stopped, until: until, authority: authority}
	if s.inspectStopped(ctx) != nil {
		c.Close()
		return ServiceResume{}, errEngine
	}
	return ServiceResume{s}, nil
}

func (s *serviceResumeState) inspectStopped(ctx context.Context) error {
	r := s.stopped.Signal.Intent.Running
	data, err := s.client.get(ctx, api+"/containers/"+r.Creation.ContainerID+"/json")
	binding := CreationReceipt{ContainerID: r.Creation.ContainerID, DaemonID: r.Creation.DaemonID}
	if err != nil || verifyContainerRecipeState(data, s.body, s.name, s.entrypoint, binding, "exited", true) != nil {
		return errEngine
	}
	observed, err := parseInspect(data, binding.ContainerID, binding.DaemonID)
	if err != nil || !observed.createdAt.Equal(r.ProviderCreatedAt) || !observed.startedAt.Equal(r.ProviderStartedAt) || !observed.finishedAt.Equal(s.stopped.ProviderFinishedAt) {
		return errEngine
	}
	return nil
}

// continuesStop requires a running container's previous finish time to be the
// original clean stop: no other run happened in between.
func (s *serviceResumeState) continuesStop(data []byte) bool {
	obj, err := object(data, inspectKeys)
	if err != nil {
		return false
	}
	observed, err := readState(obj["State"])
	if err != nil {
		return false
	}
	finished, err := time.Parse(time.RFC3339Nano, observed.FinishedAt)
	return err == nil && finished.Equal(s.stopped.ProviderFinishedAt)
}

// Start sends one POST by full container ID after reobserving its original
// clean exit. Acknowledgement is not readiness or permission to release a lock.
func (s ServiceResume) Start(ctx context.Context) (result ServiceResumeReceipt, err error) {
	if s.state == nil || ctx == nil {
		return result, errEngine
	}
	state := s.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.attempted {
		return result, errEngine
	}
	state.attempted = true
	defer func() {
		if err != nil {
			state.client.Close()
		}
	}()
	if ctx.Err() != nil || !time.Now().Before(state.until) {
		return result, errEngine
	}
	ctx, cancel := context.WithDeadline(ctx, state.until)
	defer cancel()
	if state.inspectStopped(ctx) != nil {
		return result, errEngine
	}
	intent := ServiceResumeIntent{"HostServiceResumeIntentV1", state.stopped, state.client.PeerPID(), walltime.Now(), state.until}
	_, err = state.client.exchange(ctx, http.MethodPost, api+"/containers/"+intent.Stopped.Signal.Intent.Running.Creation.ContainerID+"/start", nil, http.StatusNoContent, func(ctx context.Context) error {
		if state.authority.BeforeServiceResume(ctx, intent) != nil || ctx.Err() != nil {
			return errEngine
		}
		return state.authority.RevalidateServiceResume(ctx, intent)
	})
	if err != nil {
		return ServiceResumeReceipt{}, errEngine
	}
	receipt := ServiceResumeReceipt{"HostServiceResumeV1", intent, walltime.Now()}
	recordCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	defer stop()
	if state.authority.RecordServiceResume(recordCtx, receipt) != nil || ctx.Err() != nil || !time.Now().Before(state.until) {
		return ServiceResumeReceipt{}, errEngine
	}
	state.acknowledged = receipt
	return receipt, nil
}

// InspectRunning records one new process incarnation. MongoDB readiness, TLS,
// PBM configuration and restored protection remain separate required checks.
func (s ServiceResume) InspectRunning(ctx context.Context) (result ServiceResumedReceipt, err error) {
	if s.state == nil || ctx == nil {
		return result, errEngine
	}
	state := s.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.observed {
		return result, errEngine
	}
	state.observed = true
	defer func() {
		if err != nil {
			state.client.Close()
		}
	}()
	if state.acknowledged.Schema != "HostServiceResumeV1" || ctx.Err() != nil || !time.Now().Before(state.until) {
		return result, errEngine
	}
	ctx, cancel := context.WithDeadline(ctx, state.until)
	defer cancel()
	i := state.acknowledged.Intent
	if state.authority.RevalidateServiceResume(ctx, i) != nil {
		return result, errEngine
	}
	r := state.stopped.Signal.Intent.Running
	data, err := state.client.get(ctx, api+"/containers/"+r.Creation.ContainerID+"/json")
	if err != nil {
		return result, errEngine
	}
	current, err := readMaintenanceService(data, state.body, state.name, state.entrypoint, state.kind, r.Creation, r.ProviderCreatedAt, walltime.Now())
	if err != nil || !state.continuesStop(data) || !current.ProviderStartedAt.After(state.stopped.ProviderFinishedAt) || current.ProviderStartedAt.Before(i.ObservedAt) || current.ProviderStartedAt.After(state.acknowledged.AcknowledgedAt) || state.authority.RevalidateServiceResume(ctx, i) != nil || ctx.Err() != nil || !time.Now().Before(state.until) {
		return ServiceResumedReceipt{}, errEngine
	}
	result = ServiceResumedReceipt{"HostServiceResumedV1", state.acknowledged, current}
	if state.authority.RecordServiceResumed(ctx, result) != nil || ctx.Err() != nil || !time.Now().Before(state.until) {
		return ServiceResumedReceipt{}, errEngine
	}
	state.running = current
	return result, nil
}

// RecheckRunning observes the same resumed process through the retained
// connection. It cannot adopt a later restart or issue another start.
func (s ServiceResume) RecheckRunning(ctx context.Context) (err error) {
	if s.state == nil || ctx == nil {
		return errEngine
	}
	state := s.state
	state.mu.Lock()
	defer state.mu.Unlock()
	defer func() {
		if err != nil {
			state.client.Close()
		}
	}()
	if state.running.Schema == "" || ctx.Err() != nil || !time.Now().Before(state.until) {
		return errEngine
	}
	ctx, cancel := context.WithDeadline(ctx, state.until)
	defer cancel()
	if state.authority.RevalidateServiceResume(ctx, state.acknowledged.Intent) != nil {
		return errEngine
	}
	r := state.running
	data, err := state.client.get(ctx, api+"/containers/"+r.Creation.ContainerID+"/json")
	if err != nil {
		return errEngine
	}
	current, err := readMaintenanceService(data, state.body, state.name, state.entrypoint, state.kind, r.Creation, r.ProviderCreatedAt, walltime.Now())
	if err != nil || !state.continuesStop(data) || current.PID != r.PID || !current.ProviderStartedAt.Equal(r.ProviderStartedAt) ||
		state.authority.RevalidateServiceResume(ctx, state.acknowledged.Intent) != nil ||
		ctx.Err() != nil || !time.Now().Before(state.until) {
		return errEngine
	}
	return nil
}
