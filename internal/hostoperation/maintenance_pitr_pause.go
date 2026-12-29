// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

const (
	maintenancePauseIntentName  = "pitr-pause.intent.json"
	maintenancePauseOutcomeName = "pitr-pause.outcome.json"
)

type maintenancePauseIntentRecord struct {
	Schema              string                             `json:"schema"`
	OperationID         string                             `json:"operationId"`
	RequestSHA256       string                             `json:"requestSHA256"`
	AuthorizationSHA256 string                             `json:"authorizationSHA256"`
	StorageSHA256       string                             `json:"storageSHA256"`
	Intent              hostmongo.PBMPITRMaintenanceIntent `json:"intent"`
	RecordedAt          time.Time                          `json:"recordedAt"`
}

type maintenancePauseOutcomeRecord struct {
	Schema       string                            `json:"schema"`
	OperationID  string                            `json:"operationId"`
	IntentSHA256 string                            `json:"intentSHA256"`
	Paused       hostmongo.PBMPITRMaintenanceState `json:"paused"`
	RecordedAt   time.Time                         `json:"recordedAt"`
}

// pausePITR is internal until the authenticated maintenance command and its
// recovery-byte prerequisite are connected. A failed or ambiguous attempt
// leaves the original fence and cannot be retried in this session.
func (s *maintenanceSession) pausePITR(ctx context.Context) (hostmongo.PBMPITRMaintenanceState, error) {
	fail := func() (hostmongo.PBMPITRMaintenanceState, error) {
		if s != nil {
			s.mu.Lock()
			s.failed = true
			s.mu.Unlock()
		}
		return hostmongo.PBMPITRMaintenanceState{}, ErrMaintenanceRequest
	}
	if s == nil || ctx == nil || s.database == nil {
		return fail()
	}
	s.mu.Lock()
	if s.failed || s.pauseAttempted || s.pauseFiles[0] != nil {
		s.mu.Unlock()
		return fail()
	}
	s.pauseAttempted = true
	s.mu.Unlock()
	if s.revalidate(ctx) != nil || s.database.recheck(ctx) != nil || !s.database.pitrEnabled {
		return fail()
	}
	d := s.database
	storage, err := hostmongo.ObservePBMStorage(ctx, d.id, d.ca, d.password, d.desired)
	if err != nil || storage.ConfigurationSHA256 != d.desired.SHA256() || s.revalidate(ctx) != nil || d.recheck(ctx) != nil {
		return fail()
	}
	previous := hostmongo.PBMPITRMaintenanceState{Storage: storage, Enabled: true}
	authority := &maintenancePauseAuthority{session: s, previous: previous}
	paused, err := hostmongo.SetPBMPITRForMaintenance(ctx, d.id, d.ca, d.password, d.desired, previous, false, authority)
	if err != nil || s.revalidate(ctx) != nil || d.recheck(ctx) != nil || s.pauseFiles[1] == nil {
		return fail()
	}
	return paused, nil
}

type maintenancePauseAuthority struct {
	session  *maintenanceSession
	previous hostmongo.PBMPITRMaintenanceState
	intent   *hostmongo.PBMPITRMaintenanceIntent
}

func (a *maintenancePauseAuthority) BeforePBMPITRMaintenance(ctx context.Context, intent hostmongo.PBMPITRMaintenanceIntent) error {
	if a == nil {
		return ErrMaintenanceRequest
	}
	s := a.session
	if s == nil || a.intent != nil || !sameFreshMaintenanceConfiguration(a.previous, intent.Previous, walltime.Now()) ||
		intent.Enabled || s.revalidate(ctx) != nil || s.database.recheck(ctx) != nil {
		return ErrMaintenanceRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || s.pauseFiles[0] != nil || s.checkJournal() != nil || !s.request.fresh(walltime.Now()) {
		return ErrMaintenanceRequest
	}
	record := maintenancePauseIntentRecord{"HostMaintenancePITRPauseIntentV1", s.intent.OperationID, s.request.SHA256(), s.intent.AuthorizationSHA256, s.database.desired.SHA256(), intent, walltime.Now()}
	file, err := s.writeMaintenanceStageFile(maintenancePauseIntentName, record)
	if err != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	s.pauseFiles[0] = file
	if s.checkJournal() != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	copy := intent
	a.intent = &copy
	return nil
}

// The conditional maintenance writer independently rereads the configuration.
// Its observation time/cluster clock can advance, while every configuration
// field (including epoch, document bytes and enabled state) must stay identical.
func sameFreshMaintenanceConfiguration(previous, current hostmongo.PBMPITRMaintenanceState, now time.Time) bool {
	old, next := previous.Storage, current.Storage
	if previous.Enabled != current.Enabled || !databaseHealthFresh(old.ObservedAt, now) ||
		!databaseHealthFresh(next.ObservedAt, now) || next.ObservedAt.Before(old.ObservedAt) ||
		!timestampAtLeast(next.ClusterTime, old.ClusterTime) {
		return false
	}
	next.ClusterTime, next.ObservedAt = old.ClusterTime, old.ObservedAt
	return next == old
}

func (a *maintenancePauseAuthority) RevalidatePBMPITRMaintenance(ctx context.Context, intent hostmongo.PBMPITRMaintenanceIntent) error {
	if a == nil || a.session == nil || a.intent == nil || *a.intent != intent || a.session.revalidate(ctx) != nil || a.session.database.recheck(ctx) != nil {
		return ErrMaintenanceRequest
	}
	return nil
}

func (a *maintenancePauseAuthority) RecordPBMPITRMaintenance(ctx context.Context, intent hostmongo.PBMPITRMaintenanceIntent, paused hostmongo.PBMPITRMaintenanceState) error {
	if a == nil || a.session == nil || a.intent == nil || *a.intent != intent || !validPausedPITR(intent, paused) {
		return ErrMaintenanceRequest
	}
	s := a.session
	s.mu.Lock()
	if s.failed || s.pauseFiles[0] == nil || s.pauseFiles[1] != nil || s.checkJournal() != nil {
		s.failed = true
		s.mu.Unlock()
		return ErrMaintenanceRequest
	}
	sum := sha256.Sum256(s.pauseFiles[0].data)
	record := maintenancePauseOutcomeRecord{"HostMaintenancePITRPauseOutcomeV1", s.intent.OperationID, hex.EncodeToString(sum[:]), paused, walltime.Now()}
	file, err := s.writeMaintenanceStageFile(maintenancePauseOutcomeName, record)
	if err != nil {
		s.failed = true
		s.mu.Unlock()
		return ErrMaintenanceRequest
	}
	s.pauseFiles[1] = file
	valid := s.checkJournal() == nil
	if !valid {
		s.failed = true
	}
	s.mu.Unlock()
	if !valid || s.revalidate(ctx) != nil {
		return ErrMaintenanceRequest
	}
	return nil
}

func validPausedPITR(intent hostmongo.PBMPITRMaintenanceIntent, paused hostmongo.PBMPITRMaintenanceState) bool {
	prior, after := intent.Previous.Storage, paused.Storage
	return intent.Previous.Enabled && !intent.Enabled && !paused.Enabled && prior.ConfigID != "" && prior.ConfigurationSHA256 != "" &&
		after.ConfigID == prior.ConfigID && after.ConfigurationSHA256 == prior.ConfigurationSHA256 && after.ManifestSHA256 == prior.ManifestSHA256 &&
		after.DocumentSHA256 == intent.DocumentSHA256 && after.DocumentSHA256 != prior.DocumentSHA256 && after.Epoch == intent.Epoch &&
		!after.ObservedAt.Before(prior.ObservedAt) && timestampAtLeast(after.ClusterTime, prior.ClusterTime)
}

func timestampAtLeast(current, previous hostmongo.Timestamp) bool {
	return current.Seconds > previous.Seconds || current.Seconds == previous.Seconds && current.Increment >= previous.Increment
}

// The caller holds s.mu. Each file is create-only, fsynced and read back by
// inode, mode and exact canonical bytes before another effect can be admitted.
func (s *maintenanceSession) writeMaintenanceStageFile(name string, value any) (*enrollmentFileRecord, error) {
	dir, err := openMaintenanceDirectory(s.root)
	if err != nil {
		return nil, ErrMaintenanceRequest
	}
	defer func() { _ = dir.Close() }()
	if writeStageRecord(dir, name, value) != nil {
		return nil, ErrMaintenanceRequest
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, ErrMaintenanceRequest
	}
	info, err := dir.Lstat(name)
	if err != nil {
		return nil, ErrMaintenanceRequest
	}
	return &enrollmentFileRecord{data: raw, identity: info}, nil
}

func (s *maintenanceSession) checkPauseJournal(dir *os.Root) error {
	if s.pauseFiles[0] == nil {
		if s.pauseFiles[1] != nil {
			return ErrMaintenanceRequest
		}
		return nil
	}
	raw, err := readPinnedMaintenanceStageFile(dir, maintenancePauseIntentName, s.pauseFiles[0])
	if err != nil {
		return ErrMaintenanceRequest
	}
	var intent maintenancePauseIntentRecord
	if !decodeAutomationRecord(raw, &intent) {
		return ErrMaintenanceRequest
	}
	if !s.validPauseIntentRecord(intent) {
		return ErrMaintenanceRequest
	}
	if s.database != nil && intent.StorageSHA256 != s.database.desired.SHA256() {
		return ErrMaintenanceRequest
	}
	if s.pauseFiles[1] == nil {
		return nil
	}
	outcomeRaw, err := readPinnedMaintenanceStageFile(dir, maintenancePauseOutcomeName, s.pauseFiles[1])
	if err != nil {
		return ErrMaintenanceRequest
	}
	var outcome maintenancePauseOutcomeRecord
	sum := sha256.Sum256(raw)
	if !decodeAutomationRecord(outcomeRaw, &outcome) || outcome.Schema != "HostMaintenancePITRPauseOutcomeV1" || outcome.OperationID != s.intent.OperationID || outcome.IntentSHA256 != hex.EncodeToString(sum[:]) || !validPausedPITR(intent.Intent, outcome.Paused) || outcome.Paused.Storage.ObservedAt.After(outcome.RecordedAt) || outcome.RecordedAt.Location() != time.UTC || outcome.RecordedAt.Before(intent.RecordedAt) || outcome.RecordedAt.After(walltime.Now()) {
		return ErrMaintenanceRequest
	}
	return nil
}

func (s *maintenanceSession) validPauseIntentRecord(record maintenancePauseIntentRecord) bool {
	prior := record.Intent.Previous.Storage
	return record.Schema == "HostMaintenancePITRPauseIntentV1" && record.OperationID == s.intent.OperationID && record.AuthorizationSHA256 == s.intent.AuthorizationSHA256 &&
		hashPattern.MatchString(record.StorageSHA256) && prior.ConfigurationSHA256 == record.StorageSHA256 && automationMetadataID.MatchString(prior.ConfigID) &&
		hashPattern.MatchString(prior.DocumentSHA256) && hashPattern.MatchString(prior.ManifestSHA256) && prior.Epoch.Seconds != 0 && prior.ClusterTime.Seconds != 0 &&
		record.Intent.Epoch == prior.ClusterTime && !record.Intent.Enabled && record.Intent.Previous.Enabled && hashPattern.MatchString(record.Intent.DocumentSHA256) &&
		prior.ObservedAt.Location() == time.UTC && !prior.ObservedAt.After(record.RecordedAt) && record.RecordedAt.Location() == time.UTC &&
		!record.RecordedAt.Before(s.intent.CreatedAt) && !record.RecordedAt.After(walltime.Now()) && s.journalHasRequest(record.RequestSHA256)
}

func readPinnedMaintenanceStageFile(dir *os.Root, name string, file *enrollmentFileRecord) ([]byte, error) {
	if file == nil || len(file.data) == 0 || len(file.data) > 8192 {
		return nil, ErrMaintenanceRequest
	}
	info, err := dir.Lstat(name)
	if err != nil || !os.SameFile(info, file.identity) {
		return nil, ErrMaintenanceRequest
	}
	raw, err := readEnrollmentFile(dir, name, int64(len(file.data)))
	if err != nil || !bytes.Equal(raw, file.data) {
		return nil, ErrMaintenanceRequest
	}
	return raw, nil
}

func (s *maintenanceSession) journalHasRequest(hash string) bool {
	if !hashPattern.MatchString(hash) {
		return false
	}
	if s.intent.RequestSHA256 == hash {
		return true
	}
	for _, file := range s.refreshFiles {
		var record MaintenanceRefreshRecord
		if json.Unmarshal(file.data, &record) != nil {
			return false
		}
		if record.RequestSHA256 == hash {
			return true
		}
	}
	return false
}

var _ hostmongo.PBMPITRMaintenanceAuthority = (*maintenancePauseAuthority)(nil)
