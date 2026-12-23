// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

const maintenanceIntentName = "operation.intent.json"

// MaintenanceIntent is the create-only local fence written before service or
// cloud effects. The reviewed request and a fresh live held-lock observation
// select this exact original stack; this record is never self-authorizing.
// LockGeneration is the independently observed generation at fence creation.
// RequestLockGeneration anchors the signed request chain; a legitimate renewal
// between signing and fence creation may make these generations different.
type MaintenanceIntent struct {
	Schema                  string    `json:"schema"`
	OperationID             string    `json:"operationId"`
	Action                  string    `json:"action"`
	RequestSHA256           string    `json:"requestSHA256"`
	AuthorizationSHA256     string    `json:"authorizationSHA256"`
	LockGeneration          string    `json:"lockGeneration"`
	RequestLockGeneration   string    `json:"requestLockGeneration"`
	AutomationRecordsSHA256 string    `json:"automationRecordsSHA256"`
	CreatedAt               time.Time `json:"createdAt"`
}

type maintenanceSession struct {
	mu                         sync.Mutex
	failed                     bool
	pauseAttempted             bool
	gate                       *automationGate
	native                     *bootHostCustody
	database                   *enrolledDatabase
	services                   *maintenanceServices
	backupBucket, backupPrefix string
	backup                     hostmongo.BackupSnapshot
	root                       *os.Root
	request                    ParsedMaintenanceRequest
	pin                        string
	enrollment                 map[string]enrollmentFileRecord
	activation                 activationHistory
	intent                     MaintenanceIntent
	intentBytes                []byte
	directoryInfo, intentInfo  os.FileInfo
	refreshFiles               []enrollmentFileRecord
	pauseFiles                 [2]*enrollmentFileRecord
	drainFile                  *enrollmentFileRecord
	bridgeFile                 *enrollmentFileRecord
	bytesFile                  *enrollmentFileRecord
	routeBytesFile             *enrollmentFileRecord
	providerBoundaryFile       *enrollmentFileRecord
	serviceStopFiles           [2][3]*enrollmentFileRecord
	serviceStopAttempted       bool
	serviceStops               [2]hostdocker.ServiceStop
	serviceStopClients         [2]*hostdocker.Client
	engine                     *hostsystemd.ObservedEngine
	engineFiles                host.EngineFiles
	engineStopAttempted        bool
	engineStopIntentFile       *enrollmentFileRecord
	engineStopFiles            [2][3]*enrollmentFileRecord
	stopSealFile               *enrollmentFileRecord
	metadata, api              *http.Client
}

func (s *maintenanceSession) close() {
	if s == nil {
		return
	}
	for _, client := range s.serviceStopClients {
		client.Close()
	}
	if s.engine != nil {
		s.engine.Close()
	}
	if s.native != nil {
		s.native.close()
	}
	if s.database != nil {
		s.database.close()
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

// Consent binds the exact scheduled-backup ledger. Original service create and
// start receipts are independently retained by loadMaintenanceServices.
func maintenanceAutomationMatches(reviewSHA string, records automationRecordSet) bool {
	return hashPattern.MatchString(reviewSHA) && records.Digest == reviewSHA && records.CompletedRuns > 0 && records.LatestBackup.Name != ""
}

// beginRunningMaintenance is called only on the original running VM for stop
// and restart. The caller authenticates the controller transport and supplies
// the independently enrolled key pin. A separate resume path handles a VM
// started after a durable stop. On failure, any written fence remains.
func beginRunningMaintenance(ctx context.Context, root *os.Root, releaseKey []byte, version, pin string, request ParsedMaintenanceRequest) (*maintenanceSession, error) {
	fail := func() (*maintenanceSession, error) { return nil, ErrMaintenanceRequest }
	if ctx == nil || ctx.Err() != nil || root == nil || !request.fresh(walltime.Now()) || (request.review.Action != "stop" && request.review.Action != "restart") {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, request.request.ValidUntil)
	defer cancel()
	gate, err := acquireAutomationGate(ctx)
	if err != nil {
		return fail()
	}
	session := &maintenanceSession{gate: gate, root: root, request: request, pin: pin, metadata: metadataClient(), api: escrowAPIClient()}
	good := false
	defer func() {
		if !good {
			session.close()
		}
	}()
	if !noMaintenanceFence(root) {
		return fail()
	}
	owner, err := observeEnrolledMaintenanceRequest(ctx, root, request, pin, session.metadata, session.api)
	if err != nil || !owner.fresh(owner.target, walltime.Now()) {
		return fail()
	}
	proof, enrollment, activation, err := loadActivatedBoot(root, pin, walltime.Now())
	if err != nil || !request.matchesEnrollment(proof, enrollment) || currentBootAuthorized(root, activation, proof) != nil {
		return fail()
	}
	native, err := proof.retainHost(ctx, root, releaseKey, version)
	if err != nil {
		return fail()
	}
	session.native, session.enrollment, session.activation = native, enrollment, activation
	d, err := openEnrolledDatabase(ctx, root, releaseKey, version, pin)
	if err != nil {
		return fail()
	}
	session.database = d
	services, err := loadMaintenanceServices(root, proof, enrollment, walltime.Now())
	if err != nil {
		return fail()
	}
	session.services = &services
	session.backupBucket, session.backupPrefix = maintenanceBackupTarget(d.desired.JSON())
	if session.backupBucket == "" || session.backupPrefix == "" {
		return fail()
	}
	records, recordErr := observeQuiescentAutomation(ctx, gate, root, d.desired, enrolledBackupReader{d})
	if recordErr != nil || !maintenanceAutomationMatches(request.review.ServiceEvidenceSHA256, records) {
		return fail()
	}
	session.backup = records.LatestBackup
	if activation.revalidate(root) != nil || revalidateBootEnrollment(root, enrollment) != nil || gate.check(ctx) != nil || !noMaintenanceFence(root) {
		return fail()
	}
	intent := MaintenanceIntent{"HostMaintenanceIntentV1", request.review.OperationID, request.review.Action, request.SHA256(), proof.SHA256(), owner.generation, request.request.LockGeneration, records.Digest, walltime.Now()}
	if err := session.writeIntent(ctx, intent); err != nil {
		return fail()
	}
	good = true
	return session, nil
}

func (s *maintenanceSession) writeIntent(ctx context.Context, intent MaintenanceIntent) error {
	if s == nil || intent.AutomationRecordsSHA256 != s.request.review.ServiceEvidenceSHA256 || s.services == nil || s.services.revalidate(s.root) != nil || s.gate.check(ctx) != nil || s.native.revalidate(ctx) != nil || !s.request.fresh(walltime.Now()) || !noMaintenanceFence(s.root) || intent.Schema != "HostMaintenanceIntentV1" || intent.OperationID != s.request.review.OperationID || intent.Action != s.request.review.Action || intent.RequestSHA256 != s.request.SHA256() || intent.RequestLockGeneration != s.request.request.LockGeneration || intent.AuthorizationSHA256 != s.native.proof.SHA256() {
		return ErrMaintenanceRequest
	}
	owner, err := observeEnrolledMaintenanceRequest(ctx, s.root, s.request, s.pin, s.metadata, s.api)
	if err != nil || !owner.fresh(s.native.proof.Configuration().Control, walltime.Now()) || s.gate.check(ctx) != nil || s.services.revalidate(s.root) != nil || revalidateBootEnrollment(s.root, s.enrollment) != nil || s.activation.revalidate(s.root) != nil || !noMaintenanceFence(s.root) {
		return ErrMaintenanceRequest
	}
	intent.LockGeneration = owner.generation
	// Only an absent or empty root-owned directory is admissible. A crash
	// after directory creation but before intent is safe: no effect followed.
	if err := s.root.Mkdir(maintenanceDirectory, 0700); err == nil {
		if syncRoot(s.root) != nil {
			return ErrMaintenanceRequest
		}
	} else if !os.IsExist(err) {
		return ErrMaintenanceRequest
	}
	dir, err := openMaintenanceDirectory(s.root)
	if err != nil {
		return ErrMaintenanceRequest
	}
	defer func() { _ = dir.Close() }()
	if !noMaintenanceFence(s.root) || s.gate.check(ctx) != nil || !s.request.fresh(walltime.Now()) || !owner.fresh(s.native.proof.Configuration().Control, walltime.Now()) || s.services.revalidate(s.root) != nil || revalidateBootEnrollment(s.root, s.enrollment) != nil || s.activation.revalidate(s.root) != nil {
		return ErrMaintenanceRequest
	}
	info, err := dir.Stat(".")
	if err != nil {
		return ErrMaintenanceRequest
	}
	if err := writeStageRecord(dir, maintenanceIntentName, intent); err != nil {
		return ErrMaintenanceRequest
	}
	raw, err := json.Marshal(intent)
	if err != nil {
		return ErrMaintenanceRequest
	}
	fileInfo, err := dir.Lstat(maintenanceIntentName)
	if err != nil {
		return ErrMaintenanceRequest
	}
	s.directoryInfo, s.intentInfo, s.intent, s.intentBytes = info, fileInfo, intent, raw
	if s.checkJournal() != nil {
		return ErrMaintenanceRequest
	}
	return nil
}

// Every later effect must retain the gate and re-read the same live held
// ownership lineage. Expiry, changed local records or a lost native descriptor
// permanently invalidates this session. There is no resume from journal bytes.
// It always ends with a new full host inspection (about 3 s on a real host).
func (s *maintenanceSession) revalidate(ctx context.Context) error {
	if s == nil {
		return ErrMaintenanceRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() error { s.failed = true; return ErrMaintenanceRequest }
	if s.revalidateLocalLocked(ctx) != nil {
		return fail()
	}
	owner, err := observeEnrolledMaintenanceRequest(ctx, s.root, s.request, s.pin, s.metadata, s.api)
	if err != nil || !owner.fresh(s.native.proof.Configuration().Control, walltime.Now()) || s.gate.check(ctx) != nil || s.native.revalidate(ctx) != nil || s.checkJournal() != nil {
		return fail()
	}
	return nil
}

// revalidateLocal is revalidate without the live owner read and without a new
// host inspection while the last one is still valid (bootHostCustody.recheck):
// the retained gate, native custody, a fresh signed request, enrollment,
// activation and the journal. Steps around an effect use it; the effect itself
// follows a full revalidate.
func (s *maintenanceSession) revalidateLocal(ctx context.Context) error {
	if s == nil {
		return ErrMaintenanceRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revalidateLocalLocked(ctx) != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	return nil
}

// Caller holds s.mu.
func (s *maintenanceSession) revalidateLocalLocked(ctx context.Context) error {
	if ctx == nil || s.failed || s.services == nil || s.services.revalidate(s.root) != nil || s.gate.check(ctx) != nil || s.native.recheck(ctx) != nil || !s.request.fresh(walltime.Now()) || revalidateBootEnrollment(s.root, s.enrollment) != nil || s.activation.revalidate(s.root) != nil || s.checkJournal() != nil {
		return ErrMaintenanceRequest
	}
	return nil
}

func (s *maintenanceSession) checkJournal() error {
	if s == nil || s.directoryInfo == nil || s.intentInfo == nil || len(s.intentBytes) == 0 || len(s.refreshFiles) > 64 ||
		!validBootNumber(s.intent.LockGeneration) || !validBootNumber(s.intent.RequestLockGeneration) ||
		(s.request.review.OperationID != "" && s.intent.AutomationRecordsSHA256 != s.request.review.ServiceEvidenceSHA256) {
		return ErrMaintenanceRequest
	}
	dir, err := openMaintenanceDirectory(s.root)
	if err != nil {
		return ErrMaintenanceRequest
	}
	defer func() { _ = dir.Close() }()
	currentDir, err := dir.Stat(".")
	if err != nil || !os.SameFile(s.directoryInfo, currentDir) {
		return ErrMaintenanceRequest
	}
	handle, err := dir.Open(".")
	if err != nil {
		return ErrMaintenanceRequest
	}
	pauses := 0
	if s.pauseFiles[0] != nil {
		pauses++
	}
	if s.pauseFiles[1] != nil {
		pauses++
	}
	if s.drainFile != nil {
		pauses++
	}
	if s.bridgeFile != nil {
		pauses++
	}
	if s.bytesFile != nil {
		pauses++
	}
	if s.routeBytesFile != nil {
		pauses++
	}
	if s.providerBoundaryFile != nil {
		pauses++
	}
	for _, files := range s.serviceStopFiles {
		for _, file := range files {
			if file != nil {
				pauses++
			}
		}
	}
	if s.engineStopIntentFile != nil {
		pauses++
	}
	if s.stopSealFile != nil {
		pauses++
	}
	for _, files := range s.engineStopFiles {
		for _, file := range files {
			if file != nil {
				pauses++
			}
		}
	}
	if s.pauseFiles[1] != nil && s.pauseFiles[0] == nil {
		return ErrMaintenanceRequest
	}
	entries, err := handle.ReadDir(2 + len(s.refreshFiles) + pauses)
	closeErr := handle.Close()
	if err != nil && !errors.Is(err, io.EOF) || closeErr != nil || len(entries) != 1+len(s.refreshFiles)+pauses {
		return ErrMaintenanceRequest
	}
	names := map[string]bool{maintenanceIntentName: true}
	for i := range s.refreshFiles {
		names[maintenanceRefreshName(i+1)] = true
	}
	if s.pauseFiles[0] != nil {
		names[maintenancePauseIntentName] = true
	}
	if s.pauseFiles[1] != nil {
		names[maintenancePauseOutcomeName] = true
	}
	if s.drainFile != nil {
		names[maintenanceDrainName] = true
	}
	if s.bridgeFile != nil {
		names[maintenanceBridgeName] = true
	}
	if s.bytesFile != nil {
		names[maintenanceBytesName] = true
	}
	if s.routeBytesFile != nil {
		names[maintenanceRouteBytesName] = true
	}
	if s.providerBoundaryFile != nil {
		names[maintenanceProviderBoundaryName] = true
	}
	for index, files := range s.serviceStopFiles {
		for stage, file := range files {
			if file != nil {
				names[maintenanceServiceStopNames[index][stage]] = true
			}
		}
	}
	if s.engineStopIntentFile != nil {
		names[maintenanceEngineStopIntentName] = true
	}
	if s.stopSealFile != nil {
		names[maintenanceStopSealName] = true
	}
	for index, files := range s.engineStopFiles {
		for stage, file := range files {
			if file != nil {
				names[maintenanceEngineStopNames[index][stage]] = true
			}
		}
	}
	for _, entry := range entries {
		if !names[entry.Name()] || !entry.Type().IsRegular() {
			return ErrMaintenanceRequest
		}
		delete(names, entry.Name())
	}
	if len(names) != 0 {
		return ErrMaintenanceRequest
	}
	current, err := dir.Lstat(maintenanceIntentName)
	if err != nil || !os.SameFile(s.intentInfo, current) {
		return ErrMaintenanceRequest
	}
	raw, err := readEnrollmentFile(dir, maintenanceIntentName, 4096)
	if err != nil || !bytes.Equal(raw, s.intentBytes) {
		return ErrMaintenanceRequest
	}
	previousSHA, previousLockSHA, previousGeneration, previousAt := s.intent.RequestSHA256, "", s.intent.RequestLockGeneration, s.intent.CreatedAt
	for i, record := range s.refreshFiles {
		name := maintenanceRefreshName(i + 1)
		info, err := dir.Lstat(name)
		if err != nil || !os.SameFile(record.identity, info) {
			return ErrMaintenanceRequest
		}
		raw, err := readEnrollmentFile(dir, name, int64(len(record.data)))
		if err != nil || !bytes.Equal(raw, record.data) {
			return ErrMaintenanceRequest
		}
		var refresh MaintenanceRefreshRecord
		if json.Unmarshal(raw, &refresh) != nil || refresh.Schema != "HostMaintenanceRefreshV1" || refresh.OperationID != s.intent.OperationID || refresh.ApprovalSHA256 != s.request.request.ApprovalSHA256 || refresh.AcquisitionSHA256 != s.request.request.AcquisitionSHA256 || refresh.PreviousRequestSHA256 != previousSHA || !hashPattern.MatchString(refresh.RequestSHA256) || refresh.RequestSHA256 == previousSHA || !hashPattern.MatchString(refresh.PreviousLockSHA256) || !hashPattern.MatchString(refresh.LockSHA256) || !validBootNumber(refresh.LockGeneration) || refresh.PreviousGeneration != previousGeneration || (refresh.PreviousLockSHA256 == refresh.LockSHA256) != (refresh.PreviousGeneration == refresh.LockGeneration) || refresh.RecordedAt.IsZero() || refresh.RecordedAt.Location() != time.UTC || refresh.RecordedAt.Before(previousAt) || refresh.RecordedAt.After(walltime.Now()) || (i > 0 && refresh.PreviousLockSHA256 != previousLockSHA) {
			return ErrMaintenanceRequest
		}
		previousSHA, previousLockSHA, previousGeneration, previousAt = refresh.RequestSHA256, refresh.LockSHA256, refresh.LockGeneration, refresh.RecordedAt
	}
	if s.checkPauseJournal(dir) != nil {
		return ErrMaintenanceRequest
	}
	if s.checkDrainJournal(dir) != nil {
		return ErrMaintenanceRequest
	}
	if s.checkBridgeJournal(dir) != nil {
		return ErrMaintenanceRequest
	}
	if s.checkBytesJournal(dir) != nil {
		return ErrMaintenanceRequest
	}
	if s.checkRouteBytesJournal(dir) != nil {
		return ErrMaintenanceRequest
	}
	if s.checkProviderBoundaryJournal(dir) != nil {
		return ErrMaintenanceRequest
	}
	if s.checkServiceStopJournal(dir) != nil {
		return ErrMaintenanceRequest
	}
	if s.checkEngineStopJournal(dir) != nil {
		return ErrMaintenanceRequest
	}
	return s.checkStopSealJournal(dir)
}

func maintenanceRefreshName(index int) string { return fmt.Sprintf("refresh-%06d.json", index) }
