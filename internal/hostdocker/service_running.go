// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// ServiceRunningReceipt is configuration and process-state evidence from the
// original Docker connection, not MongoDB readiness or cleanup permission.
type ServiceRunningReceipt struct {
	Schema            string                 `json:"schema"`
	Creation          ServiceCreationReceipt `json:"creation"`
	ProviderCreatedAt time.Time              `json:"providerCreatedAt"`
	ProviderStartedAt time.Time              `json:"providerStartedAt"`
	PID               int                    `json:"pid"`
	ObservedAt        time.Time              `json:"observedAt"`
}

func (s StartedMongoService) InspectRunning(ctx context.Context) (ServiceRunningReceipt, error) {
	if ctx == nil || s.created.state == nil || !s.receipt.ProviderAcknowledged {
		return ServiceRunningReceipt{}, errEngine
	}
	state := s.created.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if !state.startAttempted || state.client == nil || s.receipt.Creation != state.receipt || !time.Now().Before(state.service.request.ExpiresAt) {
		return ServiceRunningReceipt{}, errEngine
	}
	ctx, cancel := context.WithDeadline(ctx, state.service.request.ExpiresAt)
	defer cancel()
	data, err := state.client.get(ctx, api+"/containers/"+state.receipt.ContainerID+"/json")
	if err != nil {
		return ServiceRunningReceipt{}, errEngine
	}
	return verifyRunningService(data, state.service, s.receipt, walltime.Now())
}
func verifyRunningService(data []byte, service MongoService, started ServiceStartReceipt, now time.Time) (ServiceRunningReceipt, error) {
	r := started.Creation
	if r.ServiceSHA256 != service.SHA256() || r.Name != service.Name() || !started.ProviderAcknowledged || started.Schema != "HostMongoServiceStartV1" || verifyContainerRecipe(data, service.body, service.name, "/usr/bin/mongod", CreationReceipt{ContainerID: r.ContainerID, DaemonID: r.DaemonID}, "running") != nil {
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
	var created string
	if field(obj, "Created", &created) != nil {
		return ServiceRunningReceipt{}, errEngine
	}
	creation, err := time.Parse(time.RFC3339Nano, created)
	start, startErr := time.Parse(time.RFC3339Nano, state.StartedAt)
	if err != nil || startErr != nil || !creation.Equal(started.ProviderCreatedAt) || start.After(started.ObservedAt) || now.Before(started.ObservedAt) {
		return ServiceRunningReceipt{}, errEngine
	}
	return ServiceRunningReceipt{"HostMongoServiceRunningV1", r, creation, start, state.Pid, now}, nil
}
