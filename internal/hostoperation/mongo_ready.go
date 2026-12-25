// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"os"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
)

// ReadyMongo is this claim's observed running service and pinned TLS listener.
// It does not certify replica-set initialization, users, backups or application
// connectivity. Only the original engine may consume this readiness evidence.
type ReadyMongo struct {
	service  *StartedMongo
	running  hostdocker.ServiceRunningReceipt
	record   []byte
	identity os.FileInfo
}

func (s *StartedMongo) VerifyReady(ctx context.Context) (*ReadyMongo, error) {
	if s == nil || s.engine == nil || ctx == nil {
		return nil, errEngineInstall
	}
	r := s.engine
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.mongoStarted != s || r.mongoReadyAttempted || r.admissionAttempted || r.revalidateLocked(ctx, true) != nil {
		return nil, errEngineInstall
	}
	r.mongoReadyAttempted = true
	c := s.authority.claim
	ctx, cancel := context.WithDeadline(ctx, c.record.Request.ExpiresAt)
	defer cancel()
	c.mu.Lock()
	err := s.verifyHostLocked(ctx)
	if err == nil {
		intent := struct {
			Schema      string                         `json:"schema"`
			ClaimSHA256 string                         `json:"claimSHA256"`
			Start       hostdocker.ServiceStartReceipt `json:"start"`
		}{"HostMongoReadinessIntentV1", c.Digest(), s.started.Receipt()}
		err = writeStageRecord(c.root, "mongo.ready.intent.json", intent)
	}
	c.mu.Unlock()
	if err != nil {
		return nil, errEngineInstall
	}
	first, err := s.started.InspectRunning(ctx)
	if err != nil {
		return nil, errEngineInstall
	}
	c.mu.Lock()
	tlsProof, err := s.data.state.inputs.verifyTLSLocked(ctx)
	c.mu.Unlock()
	if err != nil {
		return nil, errEngineInstall
	}
	second, err := s.started.InspectRunning(ctx)
	if err != nil || !sameMongoProcess(first, second) || r.revalidateLocked(ctx, true) != nil {
		return nil, errEngineInstall
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.verifyHostLocked(ctx) != nil {
		return nil, errEngineInstall
	}
	record := struct {
		Schema              string                           `json:"schema"`
		ClaimSHA256         string                           `json:"claimSHA256"`
		Running             hostdocker.ServiceRunningReceipt `json:"running"`
		TLS                 mongoTLSReceipt                  `json:"tls"`
		DatabaseInitialized bool                             `json:"databaseInitialized"`
	}{"HostMongoReadinessV1", c.Digest(), second, tlsProof, false}
	data, identity, err := writeMongoServiceRecord(c.root, "mongo.ready.result.json", record)
	if err != nil {
		return nil, errEngineInstall
	}
	ready := &ReadyMongo{service: s, running: second, record: data, identity: identity}
	r.mongoReady = ready
	return ready, nil
}

// Caller holds the claim lock, and the enclosing original engine guard must
// surround this check. This function makes no Docker API calls.
func (s *StartedMongo) verifyHostLocked(ctx context.Context) error {
	if s == nil || s.authority == nil || s.data == nil || s.data.state == nil || s.authority.started == nil || s.started.Receipt() != *s.authority.started || s.authority.verifyRecordsLocked() != nil || s.data.state.verifyLocked(ctx, false, true) != nil {
		return errEngineInstall
	}
	return nil
}
func sameMongoProcess(a, b hostdocker.ServiceRunningReceipt) bool {
	return a.Schema == "HostMongoServiceRunningV1" && b.Schema == a.Schema && a.Creation == b.Creation && a.ProviderCreatedAt.Equal(b.ProviderCreatedAt) && a.ProviderStartedAt.Equal(b.ProviderStartedAt) && a.PID > 0 && a.PID == b.PID
}

// Revalidate observes the same process and TLS identity again. It never adopts
// a restarted service or overwrites readiness. Mutations retain their own guards.
func (s *ReadyMongo) Revalidate(ctx context.Context) error {
	if s == nil || s.service == nil || s.service.engine == nil || ctx == nil {
		return errEngineInstall
	}
	r := s.service.engine
	r.mu.Lock()
	defer r.mu.Unlock()
	return s.revalidateLocked(ctx)
}

// Caller holds the original engine lock. Docker calls are permitted here;
// never call this from a callback that holds the backend client's request gate.
func (s *ReadyMongo) revalidateLocked(ctx context.Context) error {
	if s == nil || s.service == nil || s.service.engine == nil || s.service.authority == nil || ctx == nil {
		return errEngineInstall
	}
	r := s.service.engine
	if r.mongoReady != s || r.revalidateLocked(ctx, true) != nil {
		return errEngineInstall
	}
	c := s.service.authority.claim
	c.mu.Lock()
	err := verifyEngineRecord(c.root, "mongo.ready.result.json", s.record, s.identity)
	if err == nil {
		err = s.service.verifyHostLocked(ctx)
	}
	if err == nil {
		_, err = s.service.data.state.inputs.verifyTLSLocked(ctx)
	}
	c.mu.Unlock()
	if err != nil {
		return errEngineInstall
	}
	running, err := s.service.started.InspectRunning(ctx)
	if err != nil || !sameMongoProcess(s.running, running) || r.revalidateLocked(ctx, true) != nil {
		return errEngineInstall
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if verifyEngineRecord(c.root, "mongo.ready.result.json", s.record, s.identity) != nil || s.service.verifyHostLocked(ctx) != nil {
		return errEngineInstall
	}
	return nil
}

// The gateway invokes this before acquiring the backend request gate.
func (r *EngineObservation) revalidateForJobs(ctx context.Context) error {
	if r == nil || ctx == nil {
		return errEngineInstall
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.revalidateJobReadyLocked(ctx)
}
func (r *EngineObservation) revalidateJobReadyLocked(ctx context.Context) error {
	if r.mongoReady == nil || r.mongoReady.service == nil || r.mongoReady.service.engine != r || r.mongoStarted != r.mongoReady.service {
		return errEngineInstall
	}
	return r.mongoReady.revalidateLocked(ctx)
}

// Admission record construction holds both engine and claim locks. Live engine,
// process and TLS checks have just run under the same engine lock.
func (r *EngineObservation) verifyReadyAdmissionLocked(ctx context.Context, c *Claim) error {
	s := r.mongoReady
	if s == nil || s.service == nil || s.service.engine != r || s.service != r.mongoStarted || s.service.authority == nil || s.service.authority.claim != c || verifyEngineRecord(c.root, "mongo.ready.result.json", s.record, s.identity) != nil || s.service.verifyHostLocked(ctx) != nil {
		return errEngineInstall
	}
	return nil
}
