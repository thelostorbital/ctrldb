// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// StartedMongo retains this engine's recorded service start. It is not database
// readiness or job authority. Failure preserves all host/provider state.
type StartedMongo struct {
	engine    *EngineObservation
	data      *MongoData
	started   hostdocker.StartedMongoService
	authority *mongoServiceAuthority
}

// StartMongo creates and starts the first MongoDB container on the original
// prepared engine. All callbacks execute synchronously while r.mu is held;
// callbacks never issue Docker requests while the client request gate is held.
func (r *EngineObservation) StartMongo(ctx context.Context, data *MongoData) (*StartedMongo, error) {
	if r == nil || ctx == nil || data == nil || data.state == nil {
		return nil, errEngineInstall
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.mongoAttempted || r.admissionAttempted || len(r.imageResult) == 0 || r.revalidateLocked(ctx, true) != nil {
		return nil, errEngineInstall
	}
	c := r.installed.state.staged.inputs.claim
	ctx, cancel := context.WithDeadline(ctx, c.record.Request.ExpiresAt)
	defer cancel()
	c.mu.Lock()
	valid := data.state.inputs.inputs.claim == c && data.state.inputs.engine.SHA256() == r.installed.state.staged.files.SHA256() && data.state.volume.Receipt() == r.volume.Receipt() && c.active == engineStartStep && data.state.verifyLocked(ctx, true, true) == nil
	c.mu.Unlock()
	if !valid {
		return nil, errEngineInstall
	}
	r.mongoAttempted = true
	layout, err := hostlayout.New(r.installed.state.staged.files.StackDirectory(), r.installed.state.staged.files.DataMount())
	if err != nil {
		return nil, errEngineInstall
	}
	service, err := hostdocker.RenderMongoService(hostdocker.MongoServiceRequest{Layout: layout, ClaimSHA256: c.Digest(), BundleSHA256: c.record.Request.BundleSHA256, OperationID: c.record.Request.OperationID, ExpiresAt: c.record.Request.ExpiresAt}, walltime.Now())
	if err != nil {
		return nil, errEngineInstall
	}
	authority := &mongoServiceAuthority{observation: r, claim: c, data: data, service: service}
	created, err := r.client.CreateMongoService(ctx, service, authority)
	if err != nil {
		return nil, err
	}
	started, err := created.Start(ctx)
	if err != nil {
		return nil, err
	}
	if r.revalidateLocked(ctx, true) != nil {
		return nil, errEngineInstall
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if data.state.verifyLocked(ctx, false, true) != nil || authority.verifyRecordsLocked() != nil {
		return nil, errEngineInstall
	}
	result := &StartedMongo{engine: r, data: data, started: started, authority: authority}
	r.mongoStarted = result
	return result, nil
}

type mongoServiceAuthority struct {
	observation                              *EngineObservation
	claim                                    *Claim
	data                                     *MongoData
	service                                  hostdocker.MongoService
	createAttempted, startAttempted          bool
	daemon                                   string
	createTime, startTime, providerCreatedAt time.Time
	creation                                 *hostdocker.ServiceCreationReceipt
	started                                  *hostdocker.ServiceStartReceipt
	createRecord, startRecord                []byte
	createIdentity, startIdentity            os.FileInfo
}

func (a *mongoServiceAuthority) check(ctx context.Context) error {
	if a == nil || a.observation == nil || a.claim == nil || a.data == nil || a.data.state == nil || a.observation.revalidateLocked(ctx, false) != nil {
		return errEngineInstall
	}
	c := a.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if a.observation.installed.state.staged.inputs.claim != c || a.data.state.inputs.inputs.claim != c || c.active != engineStartStep || a.observation.admissionAttempted || a.data.state.verifyLocked(ctx, true, true) != nil {
		return errEngineInstall
	}
	return nil
}
func (a *mongoServiceAuthority) BeforeServiceCreate(ctx context.Context, service hostdocker.MongoService, daemon string) error {
	if a == nil || a.createAttempted {
		return errEngineInstall
	}
	a.createAttempted = true
	if service.SHA256() == "" || service.SHA256() != a.service.SHA256() || daemon == "" || a.check(ctx) != nil {
		return errEngineInstall
	}
	c := a.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, name := range []string{"mongo.service.create.intent.json", "mongo.service.create.result.json", "mongo.service.start.intent.json", "mongo.service.start.result.json"} {
		if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
			return errEngineInstall
		}
	}
	a.createTime = walltime.Now()
	intent := struct {
		Schema        string    `json:"schema"`
		ClaimSHA256   string    `json:"claimSHA256"`
		ServiceSHA256 string    `json:"serviceSHA256"`
		DaemonID      string    `json:"daemonId"`
		Name          string    `json:"name"`
		CreatedAt     time.Time `json:"createdAt"`
	}{"HostMongoServiceIntentV1", c.Digest(), service.SHA256(), daemon, service.Name(), a.createTime}
	if writeStageRecord(c.root, "mongo.service.create.intent.json", intent) != nil || a.data.state.verifyLocked(ctx, true, true) != nil {
		return errEngineInstall
	}
	a.daemon = daemon
	return nil
}
func (a *mongoServiceAuthority) RecordServiceCreated(ctx context.Context, r hostdocker.ServiceCreationReceipt) error {
	if a == nil || a.claim == nil || a.daemon == "" || a.creation != nil || r.Schema != "HostMongoServiceCreationV1" || r.DaemonID != a.daemon || r.ServiceSHA256 != a.service.SHA256() || r.Name != a.service.Name() || !validImageDigest("sha256:"+r.ContainerID) || r.Warnings < -1 || r.ObservedAt.Location() != time.UTC || r.ObservedAt.Before(a.createTime) || r.ObservedAt.After(walltime.Now()) {
		return errEngineInstall
	}
	c := a.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != engineStartStep || c.checkOwnership(ctx) != nil {
		return errEngineInstall
	}
	record := struct {
		Schema      string                            `json:"schema"`
		ClaimSHA256 string                            `json:"claimSHA256"`
		Receipt     hostdocker.ServiceCreationReceipt `json:"receipt"`
	}{"HostMongoServiceCreationResultV1", c.Digest(), r}
	data, identity, err := writeMongoServiceRecord(c.root, "mongo.service.create.result.json", record)
	if err != nil {
		return err
	}
	a.creation, a.createRecord, a.createIdentity = &r, data, identity
	return nil
}
func (a *mongoServiceAuthority) BeforeServiceStart(ctx context.Context, r hostdocker.ServiceCreationReceipt, created time.Time) error {
	if a == nil || a.startAttempted {
		return errEngineInstall
	}
	a.startAttempted = true
	if a.creation == nil || *a.creation != r || r.Warnings != 0 || created.IsZero() || created.Before(a.createTime) || created.After(r.ObservedAt) || a.check(ctx) != nil {
		return errEngineInstall
	}
	c := a.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if verifyEngineRecord(c.root, "mongo.service.create.result.json", a.createRecord, a.createIdentity) != nil {
		return errEngineInstall
	}
	a.startTime = walltime.Now()
	intent := struct {
		Schema            string                            `json:"schema"`
		ClaimSHA256       string                            `json:"claimSHA256"`
		Creation          hostdocker.ServiceCreationReceipt `json:"creation"`
		ProviderCreatedAt time.Time                         `json:"providerCreatedAt"`
		CreatedAt         time.Time                         `json:"createdAt"`
	}{"HostMongoServiceStartIntentV1", c.Digest(), r, created, a.startTime}
	if writeStageRecord(c.root, "mongo.service.start.intent.json", intent) != nil || a.data.state.verifyLocked(ctx, true, true) != nil {
		return errEngineInstall
	}
	a.providerCreatedAt = created
	return nil
}
func (a *mongoServiceAuthority) RecordServiceStarted(ctx context.Context, r hostdocker.ServiceStartReceipt) error {
	if a == nil || a.claim == nil || a.creation == nil || a.startTime.IsZero() || a.started != nil || r.Schema != "HostMongoServiceStartV1" || r.Creation != *a.creation || !r.ProviderAcknowledged || a.providerCreatedAt.IsZero() || r.ProviderCreatedAt != a.providerCreatedAt || r.ObservedAt.Location() != time.UTC || r.ObservedAt.Before(a.startTime) || r.ObservedAt.After(walltime.Now()) {
		return errEngineInstall
	}
	c := a.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != engineStartStep || c.checkOwnership(ctx) != nil || verifyEngineRecord(c.root, "mongo.service.create.result.json", a.createRecord, a.createIdentity) != nil {
		return errEngineInstall
	}
	record := struct {
		Schema      string                         `json:"schema"`
		ClaimSHA256 string                         `json:"claimSHA256"`
		Receipt     hostdocker.ServiceStartReceipt `json:"receipt"`
	}{"HostMongoServiceStartResultV1", c.Digest(), r}
	data, identity, err := writeMongoServiceRecord(c.root, "mongo.service.start.result.json", record)
	if err != nil {
		return err
	}
	a.started, a.startRecord, a.startIdentity = &r, data, identity
	return nil
}
func (a *mongoServiceAuthority) verifyRecordsLocked() error {
	if a.creation == nil || a.started == nil || verifyEngineRecord(a.claim.root, "mongo.service.create.result.json", a.createRecord, a.createIdentity) != nil || verifyEngineRecord(a.claim.root, "mongo.service.start.result.json", a.startRecord, a.startIdentity) != nil {
		return errEngineInstall
	}
	return nil
}
func writeMongoServiceRecord(root *os.Root, name string, record any) ([]byte, os.FileInfo, error) {
	if writeStageRecord(root, name, record) != nil {
		return nil, nil, errEngineInstall
	}
	data, err := json.Marshal(record)
	if err != nil {
		return nil, nil, errEngineInstall
	}
	identity, err := root.Lstat(name)
	if err != nil || verifyEngineRecord(root, name, data, identity) != nil {
		return nil, nil, errEngineInstall
	}
	return data, identity, nil
}
