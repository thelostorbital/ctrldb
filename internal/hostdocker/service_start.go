// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"context"
	"net/http"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// The same durable authority that recorded creation must authorize startup.
// A receipt supplied by another process cannot reconstruct this capability.
type MongoServiceStartAuthority interface {
	BeforeServiceStart(context.Context, ServiceCreationReceipt, time.Time) error
	RecordServiceStarted(context.Context, ServiceStartReceipt) error
}
type ServiceStartReceipt struct {
	Schema               string                 `json:"schema"`
	Creation             ServiceCreationReceipt `json:"creation"`
	ProviderCreatedAt    time.Time              `json:"providerCreatedAt"`
	ObservedAt           time.Time              `json:"observedAt"`
	ProviderAcknowledged bool                   `json:"providerAcknowledged"`
}

// StartedMongoService proves only a durably recorded start acknowledgment.
// Configuration, process state and TLS readiness still require observation.
type StartedMongoService struct {
	created CreatedMongoService
	receipt ServiceStartReceipt
}

func (s StartedMongoService) Receipt() ServiceStartReceipt { return s.receipt }

type ServiceStartEvidenceError struct{ receipt ServiceStartReceipt }

func (e *ServiceStartEvidenceError) Error() string {
	return "MongoDB start acknowledged but evidence not durable; preserve claim and investigate"
}
func (e *ServiceStartEvidenceError) Receipt() ServiceStartReceipt { return e.receipt }

// Start consumes one attempt across copies, refuses a used or changed
// container, and starts only by its recorded full ID. Exclusive engine custody
// is required throughout; namespace checks alone cannot exclude another writer.
func (s CreatedMongoService) Start(ctx context.Context) (StartedMongoService, error) {
	if s.state == nil || ctx == nil {
		return StartedMongoService{}, errEngine
	}
	state := s.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.startAttempted {
		return StartedMongoService{}, errEngine
	}
	state.startAttempted = true
	authority, ok := state.authority.(MongoServiceStartAuthority)
	c := state.client
	if !ok || c == nil || c.gatewayBound == nil || c.gatewayBound.Load() || !time.Now().Before(state.service.request.ExpiresAt) {
		return StartedMongoService{}, errEngine
	}
	ctx, cancel := context.WithDeadline(ctx, state.service.request.ExpiresAt)
	defer cancel()
	namespace, err := c.get(ctx, api+"/containers/json?all=true")
	baseline := map[string]bool{}
	if err != nil || verifyNamespace(namespace, map[string]*gatewayJob{}, baseline) != nil || len(baseline) != 1 || !baseline[state.receipt.ContainerID] {
		return StartedMongoService{}, errEngine
	}
	data, err := c.get(ctx, api+"/containers/"+state.receipt.ContainerID+"/json")
	receipt := state.receipt
	binding := CreationReceipt{ContainerID: receipt.ContainerID, DaemonID: receipt.DaemonID}
	if err != nil || verifyCreatedRecipe(data, state.service.body, state.service.name, "/usr/bin/mongod", binding) != nil {
		return StartedMongoService{}, errEngine
	}
	observation, err := parseInspect(data, receipt.ContainerID, receipt.DaemonID)
	if err != nil || observation.createdAt.After(receipt.ObservedAt) {
		return StartedMongoService{}, errEngine
	}
	_, err = c.exchange(ctx, http.MethodPost, api+"/containers/"+receipt.ContainerID+"/start", nil, http.StatusNoContent, func(current context.Context) error {
		if c.gatewayBound.Load() {
			return errEngine
		}
		return authority.BeforeServiceStart(current, receipt, observation.createdAt)
	})
	if err != nil {
		return StartedMongoService{}, errEngine
	}
	result := ServiceStartReceipt{"HostMongoServiceStartV1", receipt, observation.createdAt, walltime.Now(), true}
	recordCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	defer stop()
	if authority.RecordServiceStarted(recordCtx, result) != nil {
		return StartedMongoService{}, &ServiceStartEvidenceError{receipt: result}
	}
	return StartedMongoService{created: s, receipt: result}, nil
}
