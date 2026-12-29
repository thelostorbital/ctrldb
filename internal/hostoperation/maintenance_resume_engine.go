// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// This constructor is intentionally reachable only through live resume custody.
// Normal newBootJournal still requires an absent maintenance fence.
func (s *maintenanceResumeSession) newResumeBootJournal(ctx context.Context) (*bootJournal, error) {
	if s == nil || s.revalidate(ctx) != nil || !s.engineAttempted || s.bootJournal != nil ||
		s.journal == nil || len(s.journal.records) != 1 ||
		inspectPriorBootRuns(s.root, s.bootID, s.native.proof.SHA256(), s.expected.engine) != nil {
		return nil, ErrMaintenanceRequest
	}
	if err := s.root.Mkdir(bootRunsDirectory, 0700); err == nil {
		if syncRoot(s.root) != nil {
			return nil, ErrMaintenanceRequest
		}
	} else if !os.IsExist(err) {
		return nil, ErrMaintenanceRequest
	}
	parent, err := openBootRuns(s.root)
	if err != nil {
		return nil, ErrMaintenanceRequest
	}
	j := &bootJournal{gate: s.gate, root: s.root, parent: parent, id: s.bootID,
		authorizationSHA: s.native.proof.SHA256(), engineSHA: s.expected.engine.SHA256(), resume: s}
	good := false
	defer func() {
		if !good {
			j.close()
		}
	}()
	j.parentInfo, err = parent.Stat(".")
	if err != nil || s.revalidate(ctx) != nil ||
		inspectPriorBootRuns(s.root, s.bootID, j.authorizationSHA, s.expected.engine) != nil {
		return nil, ErrMaintenanceRequest
	}
	if parent.Mkdir(s.bootID, 0700) != nil || syncRoot(parent) != nil {
		return nil, ErrMaintenanceRequest
	}
	j.child, err = openBootRun(parent, s.bootID)
	if err != nil {
		return nil, ErrMaintenanceRequest
	}
	j.childInfo, err = j.child.Stat(".")
	if err != nil {
		return nil, ErrMaintenanceRequest
	}
	s.mu.Lock()
	s.bootJournal = j
	s.mu.Unlock()
	if j.record(ctx, bootStep{Step: "intent", ObservedAt: walltime.Now()}) != nil {
		return nil, ErrMaintenanceRequest
	}
	good = true
	return j, nil
}

type maintenanceEngineResumed struct {
	Schema              string                     `json:"schema"`
	OperationID         string                     `json:"operationId"`
	BootID              string                     `json:"bootId"`
	AuthorizationSHA256 string                     `json:"authorizationSHA256"`
	EngineSHA256        string                     `json:"engineSHA256"`
	BootJournalSHA256   string                     `json:"bootJournalSHA256"`
	Loaded              []hostsystemd.LoadReceipt  `json:"loaded"`
	Started             []hostsystemd.StartReceipt `json:"started"`
	ObservedAt          time.Time                  `json:"observedAt"`
}

func (s *maintenanceResumeSession) startEngine(ctx context.Context) (maintenanceEngineResumed, error) {
	fail := func() (maintenanceEngineResumed, error) {
		if s != nil {
			s.mu.Lock()
			s.failed = true
			s.mu.Unlock()
		}
		return maintenanceEngineResumed{}, ErrMaintenanceRequest
	}
	if s == nil || s.revalidate(ctx) != nil {
		return fail()
	}
	s.mu.Lock()
	if s.failed || s.closed || s.engineAttempted || s.journal == nil || len(s.journal.records) != 1 {
		s.mu.Unlock()
		return fail()
	}
	s.engineAttempted = true
	s.mu.Unlock()
	ctx, cancel := context.WithDeadline(ctx, s.request.request.ValidUntil)
	defer cancel()
	// The service and health commands use this connection too; the session
	// closes it.
	client, err := hostsystemd.OpenRetained(ctx)
	if err != nil {
		return fail()
	}
	s.engineClient = client
	journal, err := s.newResumeBootJournal(ctx)
	if err != nil {
		return fail()
	}
	a := &bootStartup{gate: s.gate, native: s.native, root: s.root, pin: s.pin,
		enrollment: s.enrollment, activation: s.activation, files: s.expected.engine,
		journal: journal, resume: s}
	s.engineAuthority = a
	loaded, err := client.ReferenceInstalledEngine(ctx, s.expected.engine, a)
	if err != nil {
		return fail()
	}
	s.engineLoaded = loaded
	if len(a.loads) != 2 || !slices.Equal(loaded.Receipts(), a.loads) || a.check(ctx) != nil {
		return fail()
	}
	running, err := loaded.StartUnits(ctx, a)
	if err != nil {
		return fail()
	}
	s.engineRunning = running
	if len(a.completed) != 2 || !slices.Equal(running.Receipts(), a.completed) ||
		running.Revalidate(ctx) != nil || a.check(ctx) != nil || journal.next != 11 {
		return fail()
	}
	raw, err := json.Marshal(journal.raw)
	if err != nil {
		return fail()
	}
	receipt := maintenanceEngineResumed{"HostMaintenanceEngineResumedV1", s.request.review.OperationID, s.bootID,
		s.native.proof.SHA256(), s.expected.engine.SHA256(), maintenanceDigest(raw),
		slices.Clone(a.loads), slices.Clone(a.completed), walltime.Now()}
	if s.journal.append(ctx, "engine-completed", receipt, receipt.ObservedAt) != nil ||
		s.revalidate(ctx) != nil || running.Revalidate(ctx) != nil {
		return fail()
	}
	// The boot journal intentionally still lacks health and complete records.
	// Original containers, database/PITR recovery and fence closure follow.
	return receipt, nil
}
