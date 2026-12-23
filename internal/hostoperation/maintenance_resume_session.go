// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"net/http"
	"os"
	"sync"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// This live custody is never reconstructed from journal bytes. Admission is
// read-only apart from retaining the kernel automation gate. Concrete startup
// stages must still write durable intent and revalidate immediately before each
// effect. Closing or losing custody leaves the original maintenance fence.
type maintenanceResumeSession struct {
	mu                                sync.Mutex
	failed, closed                    bool
	root                              *os.Root
	pin, bootID                       string
	request                           ParsedMaintenanceRequest
	history                           *maintenanceResumeHistory
	gate                              *automationGate
	native                            *bootHostCustody
	enrollment                        map[string]enrollmentFileRecord
	activation                        activationHistory
	expected                          maintenanceResumeInputs
	metadata, api                     *http.Client
	journalAttempted, engineAttempted bool
	journal                           *maintenanceResumeJournal
	bootJournal                       *bootJournal
	engineClient                      *hostsystemd.Client
	engineLoaded                      *hostsystemd.LoadedUnits
	engineRunning                     *hostsystemd.RunningUnits
	engineAuthority                   *bootStartup
	servicesAttempted                 bool
	serviceClients                    [2]*hostdocker.Client
	serviceResumes                    [2]hostdocker.ServiceResume
	serviceReceipts                   [2]hostdocker.ServiceResumedReceipt
	healthAttempted                   bool
	database                          *enrolledDatabase
	health                            *maintenanceResumeHealth
	pitrAttempted                     bool
	pitrAuthority                     *maintenanceResumePITRAuthority
	recovered                         *maintenanceRecoveredHealth
	recoveredProbes                   int
	completionHealthAttempted         bool
	completionHealth                  *maintenanceResumeCompletionHealth
	bootCompletionAttempted           bool
	bootCompleted                     *BootStartResult
	completionAttempted               bool
}

func (s *maintenanceResumeSession) close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed, s.failed = true, true
	if s.database != nil {
		s.database.close()
	}
	for _, client := range s.serviceClients {
		client.Close()
	}
	if s.engineRunning != nil {
		s.engineRunning.Close()
	}
	if s.engineLoaded != nil {
		s.engineLoaded.Close()
	}
	if s.engineClient != nil {
		s.engineClient.Close()
	}
	if s.bootJournal != nil {
		s.bootJournal.close()
	}
	if s.journal != nil {
		s.journal.close()
	}
	if s.native != nil {
		s.native.close()
	}
	if s.gate != nil {
		_ = s.gate.close()
	}
	if s.metadata != nil {
		s.metadata.CloseIdleConnections()
	}
	if s.api != nil {
		s.api.CloseIdleConnections()
	}
}

func beginMaintenanceResume(ctx context.Context, root *os.Root, releaseKey []byte, version, pin string, signed []byte) (*maintenanceResumeSession, error) {
	fail := func() (*maintenanceResumeSession, error) { return nil, ErrMaintenanceRequest }
	if ctx == nil || ctx.Err() != nil || root == nil || len(releaseKey) == 0 || version == "" {
		return fail()
	}
	request, err := VerifyMaintenanceEnvelope(root, pin, signed, walltime.Now())
	if err != nil || request.review.Action != "restart" || !request.review.PITREnabled {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, request.request.ValidUntil)
	defer cancel()
	gate, err := acquireAutomationGate(ctx)
	if err != nil {
		return fail()
	}
	s := &maintenanceResumeSession{root: root, pin: pin, request: request, gate: gate,
		metadata: metadataClient(), api: escrowAPIClient()}
	accepted := false
	defer func() {
		if !accepted {
			s.close()
		}
	}()
	proof, enrollment, activation, err := loadActivatedBoot(root, pin, walltime.Now())
	if err != nil || root.Name() != proof.Configuration().StackDirectory || !request.matchesEnrollment(proof, enrollment) {
		return fail()
	}
	s.enrollment, s.activation = enrollment, activation
	native, err := proof.retainHost(ctx, root, releaseKey, version)
	if err != nil {
		return fail()
	}
	s.native = native
	c := proof.Configuration()
	layout, err := hostlayout.New(c.StackDirectory, c.DataMount)
	if err != nil {
		return fail()
	}
	files, err := host.RenderEngine(layout)
	if err != nil || files.SHA256() != c.EngineSHA256 || files.RuntimeSHA256() != c.RuntimeSHA256 {
		return fail()
	}
	services, err := loadMaintenanceServices(root, proof, enrollment, walltime.Now())
	if err != nil {
		return fail()
	}
	desired, err := enrolledHealthStorage(proof, enrollment)
	if err != nil {
		return fail()
	}
	bucket, prefix := maintenanceBackupTarget(desired.JSON())
	s.expected = maintenanceResumeInputs{files, services, bucket, prefix}
	bootID, err := currentBootID()
	if err != nil || bootID == activation.bootID {
		return fail()
	}
	s.bootID = bootID
	history, err := readMaintenanceResumeHistory(ctx, root, request, proof.SHA256(), bootID, s.expected, walltime.Now())
	if err != nil {
		return fail()
	}
	s.history = history
	// Prior authorized boots must be complete; an interrupted native startup on
	// this new boot cannot be adopted as part of maintenance recovery.
	if currentBootAuthorizedAt(root, activation.bootID, history.seal.StoppedBootID, proof.SHA256(), files) != nil ||
		inspectPriorBootRuns(root, bootID, proof.SHA256(), files) != nil || s.revalidate(ctx) != nil ||
		!history.current(ctx, request, bootID, walltime.Now()) {
		return fail()
	}
	accepted = true
	return s, nil
}

// Caller holds s.mu. This verifies retained local/native custody without
// selecting a cloud generation, so refresh can authenticate the next owner.
func (s *maintenanceResumeSession) checkLocal(ctx context.Context) error {
	if s == nil {
		return ErrMaintenanceRequest
	}
	fail := func() error { s.failed = true; return ErrMaintenanceRequest }
	if s.failed || s.closed || ctx == nil || ctx.Err() != nil || s.root == nil ||
		s.native == nil || s.history == nil || s.history.stopped == nil ||
		s.metadata == nil || s.api == nil || !s.request.fresh(walltime.Now()) ||
		s.gate.check(ctx) != nil || s.expected.services.revalidate(s.root) != nil ||
		revalidateBootEnrollment(s.root, s.enrollment) != nil || s.activation.revalidate(s.root) != nil ||
		s.history.stopped.checkJournal() != nil || s.native.recheck(ctx) != nil {
		return fail()
	}
	if (s.journal != nil && s.journal.revalidate() != nil) ||
		(s.bootJournal != nil && s.bootJournal.revalidate() != nil) {
		return fail()
	}
	if s.journal != nil && len(s.journal.records) > 0 {
		requests, err := s.journal.requests()
		if err != nil || requests[len(requests)-1].SHA256() != s.request.SHA256() {
			return fail()
		}
	}
	bootID, err := currentBootID()
	if err != nil || bootID != s.bootID || bootID == s.history.seal.StoppedBootID {
		return fail()
	}
	if !s.request.fresh(walltime.Now()) || ctx.Err() != nil || s.gate.check(ctx) != nil {
		return fail()
	}
	return nil
}

// revalidateLocal is revalidate without the live owner read. Steps bracketed
// by full revalidations use it (checkResumedServices).
func (s *maintenanceResumeSession) revalidateLocal(ctx context.Context) error {
	if s == nil {
		return ErrMaintenanceRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkLocal(ctx)
}

func (s *maintenanceResumeSession) revalidate(ctx context.Context) error {
	if s == nil {
		return ErrMaintenanceRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.checkLocal(ctx) != nil {
		return ErrMaintenanceRequest
	}
	owner, err := observeEnrolledMaintenanceRequest(ctx, s.root, s.request, s.pin, s.metadata, s.api)
	if err != nil || s.checkLocal(ctx) != nil || !owner.fresh(s.native.proof.Configuration().Control, walltime.Now()) {
		s.failed = true
		return ErrMaintenanceRequest
	}
	// History was admitted while the predecessor lease was live. Subsequent
	// effects use this fresh authenticated request and independently read owner;
	// historical request bytes never extend either of their deadlines.
	return nil
}
