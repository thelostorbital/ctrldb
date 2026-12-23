// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"context"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// MongoServiceAuthority must consume the claim's approval, revalidate host,
// mounted data and staged files, and persist intent before returning. Callbacks
// cannot call the client because its request gate may be held.
type MongoServiceAuthority interface {
	BeforeServiceCreate(context.Context, MongoService, string) error
	RecordServiceCreated(context.Context, ServiceCreationReceipt) error
}
type ServiceCreationReceipt struct {
	Schema        string    `json:"schema"`
	DaemonID      string    `json:"daemonId"`
	ContainerID   string    `json:"containerId"`
	ServiceSHA256 string    `json:"serviceSHA256"`
	Name          string    `json:"name"`
	ObservedAt    time.Time `json:"observedAt"`
	Warnings      int       `json:"warnings"`
}
type ServiceCreationEvidenceError struct{ receipt ServiceCreationReceipt }

func (e *ServiceCreationEvidenceError) Error() string {
	return "MongoDB container creation not durably approved; preserve claim and investigate"
}
func (e *ServiceCreationEvidenceError) Receipt() ServiceCreationReceipt { return e.receipt }

type CreatedMongoService struct{ state *createdMongoService }
type createdMongoService struct {
	mu             sync.Mutex
	client         *Client
	service        MongoService
	authority      MongoServiceAuthority
	receipt        ServiceCreationReceipt
	startAttempted bool
}

func (s CreatedMongoService) Receipt() ServiceCreationReceipt {
	if s.state == nil {
		return ServiceCreationReceipt{}
	}
	return s.state.receipt
}

// CreateMongoService permits one initial service creation on the original
// engine connection, before job binding and only in an empty container
// namespace. It never retries, adopts a conflict, starts or deletes a container.
func (c *Client) CreateMongoService(ctx context.Context, service MongoService, authority MongoServiceAuthority) (CreatedMongoService, error) {
	if c == nil || c.done == nil || c.gateway != nil || c.serviceAttempted == nil || c.gatewayBound == nil || ctx == nil || ctx.Err() != nil || authority == nil || service.digest == "" || len(service.body) == 0 || !time.Now().Before(service.request.ExpiresAt) || c.gatewayBound.Load() {
		return CreatedMongoService{}, errEngine
	}
	if !c.serviceAttempted.CompareAndSwap(false, true) {
		return CreatedMongoService{}, errEngine
	}
	ctx, cancel := context.WithDeadline(ctx, service.request.ExpiresAt)
	defer cancel()
	namespace, err := c.get(ctx, api+"/containers/json?all=true")
	baseline := map[string]bool{}
	if err != nil || verifyNamespace(namespace, map[string]*gatewayJob{}, baseline) != nil || len(baseline) != 0 {
		return CreatedMongoService{}, errEngine
	}
	query := url.Values{"name": {service.name}, "platform": {"linux/amd64"}}
	data, err := c.exchange(ctx, http.MethodPost, api+"/containers/create?"+query.Encode(), service.body, http.StatusCreated, func(current context.Context) error {
		if c.gatewayBound.Load() {
			return errEngine
		}
		return authority.BeforeServiceCreate(current, service, c.daemonID)
	})
	if err != nil {
		return CreatedMongoService{}, errEngine
	}
	obj, err := object(data, "Id Warnings")
	var id string
	if err != nil || field(obj, "Id", &id) != nil || !fullID.MatchString(id) {
		c.Close()
		return CreatedMongoService{}, errEngine
	}
	warnings := -1
	var values []string
	if field(obj, "Warnings", &values) == nil {
		warnings = len(values)
	}
	receipt := ServiceCreationReceipt{"HostMongoServiceCreationV1", c.daemonID, id, service.digest, service.name, walltime.Now(), warnings}
	recordCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	defer stop()
	if authority.RecordServiceCreated(recordCtx, receipt) != nil || warnings != 0 {
		c.Close()
		return CreatedMongoService{}, &ServiceCreationEvidenceError{receipt: receipt}
	}
	return CreatedMongoService{state: &createdMongoService{client: c, service: service, authority: authority, receipt: receipt}}, nil
}
