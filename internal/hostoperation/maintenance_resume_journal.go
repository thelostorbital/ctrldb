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
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

const maintenanceResumeDirectory = "maintenance-resume"

var maintenanceResumeSteps = [...]string{
	"intent", "engine-completed", "mongo-intent", "mongo-acknowledged", "mongo-started",
	"pbm-intent", "pbm-acknowledged", "pbm-started", "health", "pitr-intent",
	"pitr-completed", "recovered-health", "completion-health", "complete",
}

type maintenanceResumeRecord struct {
	Schema         string          `json:"schema"`
	OperationID    string          `json:"operationId"`
	BootID         string          `json:"bootId"`
	Step           string          `json:"step"`
	PreviousSHA256 string          `json:"previousSHA256"`
	Payload        json.RawMessage `json:"payload"`
	RecordedAt     time.Time       `json:"recordedAt"`
}

type maintenanceResumeIntent struct {
	Schema, StopSealSHA256, AuthorizationSHA256, EngineSHA256, RequestSHA256 string
	Request                                                                  json.RawMessage
}

type maintenanceResumeJournal struct {
	root, child       *os.Root
	directoryInfo     os.FileInfo
	operation, bootID string
	records           []enrollmentFileRecord
	refreshes         []enrollmentFileRecord
	failed, closed    bool
	// replayed is the request chain already verified from exactly the bytes
	// whose digest is replayedSHA (requests).
	replayed    []ParsedMaintenanceRequest
	replayedSHA string
}

func resumeStepName(index int) string {
	return fmt.Sprintf("%02d-%s.json", index, maintenanceResumeSteps[index])
}

// Filesystem plumbing only; caller must retain live native admission before
// creating it. Existing directories, including empty interrupted ones, refuse.
func createMaintenanceResumeJournal(root *os.Root, operation, bootID string) (*maintenanceResumeJournal, error) {
	if root == nil || !operationPattern.MatchString(operation) || !bootIDPattern.MatchString(bootID) ||
		bootID == "00000000-0000-0000-0000-000000000000" || verifyVisibleBootRoot(root) != nil {
		return nil, ErrMaintenanceRequest
	}
	if root.Mkdir(maintenanceResumeDirectory, 0700) != nil || syncRoot(root) != nil {
		return nil, ErrMaintenanceRequest
	}
	child, err := openRootOwnedDirectory(root, maintenanceResumeDirectory)
	if err != nil {
		return nil, ErrMaintenanceRequest
	}
	j := &maintenanceResumeJournal{root: root, child: child, operation: operation, bootID: bootID}
	j.directoryInfo, err = child.Stat(".")
	if err != nil || j.revalidate() != nil {
		j.close()
		return nil, ErrMaintenanceRequest
	}
	return j, nil
}

func (j *maintenanceResumeJournal) close() {
	if j != nil && !j.closed {
		j.closed = true
		if j.child != nil {
			_ = j.child.Close()
		}
	}
}

func (j *maintenanceResumeJournal) revalidate() error {
	if j == nil || j.failed || j.closed || j.root == nil || j.child == nil ||
		len(j.records) > len(maintenanceResumeSteps) || len(j.refreshes) > 64 || verifyVisibleBootRoot(j.root) != nil {
		return ErrMaintenanceRequest
	}
	info, err := j.root.Lstat(maintenanceResumeDirectory)
	if err != nil || !os.SameFile(info, j.directoryInfo) || info.Mode() != os.ModeDir|0700 {
		return ErrMaintenanceRequest
	}
	handle, err := j.child.Open(".")
	if err != nil {
		return ErrMaintenanceRequest
	}
	entries, readErr := handle.ReadDir(len(maintenanceResumeSteps) + 65)
	closeErr := handle.Close()
	if (readErr != nil && !errors.Is(readErr, io.EOF)) || closeErr != nil || len(entries) != len(j.records)+len(j.refreshes) {
		return ErrMaintenanceRequest
	}
	names := make(map[string]bool, len(entries))
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			return ErrMaintenanceRequest
		}
		names[entry.Name()] = true
	}
	previous, at := "", time.Time{}
	for index, record := range j.records {
		name := resumeStepName(index)
		if !names[name] || len(record.data) == 0 || len(record.data) > maxMaintenanceStopSealBytes {
			return ErrMaintenanceRequest
		}
		info, err := j.child.Lstat(name)
		if err != nil || !os.SameFile(info, record.identity) {
			return ErrMaintenanceRequest
		}
		raw, err := readEnrollmentFile(j.child, name, int64(len(record.data)))
		var r maintenanceResumeRecord
		if err != nil || !bytes.Equal(raw, record.data) || !decodeAutomationRecord(raw, &r) ||
			r.Schema != "HostMaintenanceResumeStageV1" || r.OperationID != j.operation || r.BootID != j.bootID ||
			r.Step != maintenanceResumeSteps[index] || r.PreviousSHA256 != previous || len(r.Payload) == 0 ||
			!maintenanceEngineTime(r.RecordedAt) || r.RecordedAt.Before(at) {
			return ErrMaintenanceRequest
		}
		previous, at = maintenanceDigest(raw), r.RecordedAt
	}
	return j.checkRefreshFiles(names)
}

// Recording alone never authorizes effects or fence release. Each concrete
// stage validates its payload and live authority before calling append.
func (j *maintenanceResumeJournal) append(ctx context.Context, step string, payload any, at time.Time) error {
	fail := func() error {
		if j != nil {
			j.failed = true
		}
		return ErrMaintenanceRequest
	}
	if j == nil || ctx == nil || ctx.Err() != nil || j.revalidate() != nil ||
		len(j.records) >= len(maintenanceResumeSteps) || step != maintenanceResumeSteps[len(j.records)] ||
		!maintenanceEngineTime(at) {
		return fail()
	}
	raw, err := json.Marshal(payload)
	if err != nil || len(raw) == 0 || bytes.Equal(raw, []byte("null")) || len(raw) > MaxMaintenanceEnvelopeBytes {
		return fail()
	}
	previous := ""
	if len(j.records) > 0 {
		last := j.records[len(j.records)-1].data
		var prior maintenanceResumeRecord
		if !decodeAutomationRecord(last, &prior) || at.Before(prior.RecordedAt) {
			return fail()
		}
		previous = maintenanceDigest(last)
	}
	if len(j.refreshes) > 0 {
		var last maintenanceResumeRefresh
		if !decodeAutomationRecord(j.refreshes[len(j.refreshes)-1].data, &last) || at.Before(last.RecordedAt) {
			return fail()
		}
	}
	record := maintenanceResumeRecord{"HostMaintenanceResumeStageV1", j.operation, j.bootID, step, previous, raw, at}
	name := resumeStepName(len(j.records))
	if ctx.Err() != nil || writeStageRecord(j.child, name, record) != nil {
		return fail()
	}
	data, err := json.Marshal(record)
	info, statErr := j.child.Lstat(name)
	if err != nil || statErr != nil {
		return fail()
	}
	j.records = append(j.records, enrollmentFileRecord{data: data, identity: info})
	if j.revalidate() != nil || ctx.Err() != nil {
		return fail()
	}
	return nil
}

func (s *maintenanceResumeSession) beginJournal(ctx context.Context) error {
	if s == nil || s.revalidate(ctx) != nil {
		return ErrMaintenanceRequest
	}
	s.mu.Lock()
	if s.journalAttempted || s.journal != nil || s.failed || s.closed {
		s.failed = true
		s.mu.Unlock()
		return ErrMaintenanceRequest
	}
	s.journalAttempted = true
	s.mu.Unlock()
	journal, err := createMaintenanceResumeJournal(s.root, s.request.review.OperationID, s.bootID)
	if err != nil {
		s.mu.Lock()
		s.failed = true
		s.mu.Unlock()
		return ErrMaintenanceRequest
	}
	s.mu.Lock()
	s.journal = journal
	s.mu.Unlock()
	if s.revalidate(ctx) != nil {
		return ErrMaintenanceRequest
	}
	request, err := json.Marshal(s.request.request)
	if err != nil || journal.append(ctx, "intent", maintenanceResumeIntent{"HostMaintenanceResumeIntentV1", maintenanceDigest(s.history.stopped.stopSealFile.data),
		s.native.proof.SHA256(), s.expected.engine.SHA256(), s.request.SHA256(), request}, walltime.Now()) != nil {
		s.mu.Lock()
		s.failed = true
		s.mu.Unlock()
		return ErrMaintenanceRequest
	}
	return s.revalidate(ctx)
}
