// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type maintenanceResumeRefresh struct {
	Schema                string          `json:"schema"`
	OperationID           string          `json:"operationId"`
	BootID                string          `json:"bootId"`
	PreviousSHA256        string          `json:"previousSHA256"`
	PreviousRequestSHA256 string          `json:"previousRequestSHA256"`
	StageSHA256           string          `json:"stageSHA256"`
	RequestSHA256         string          `json:"requestSHA256"`
	Request               json.RawMessage `json:"request"`
	RecordedAt            time.Time       `json:"recordedAt"`
}

func resumeRefreshName(index int) string { return fmt.Sprintf("request-refresh.%03d.json", index+1) }

// requests replays the request chain. The caller separately pins every file.
// Each refresh record embeds a whole request (about 70 KB for a real plan), a
// restart collects dozens, and every custody check replays them twice, so an
// unchanged journal reuses the chain verified from the same bytes.
func (j *maintenanceResumeJournal) requests() ([]ParsedMaintenanceRequest, error) {
	if j == nil {
		return nil, ErrMaintenanceRequest
	}
	digest := j.dataSHA256()
	if j.replayedSHA != digest {
		replayed, err := j.replayRequests()
		if err != nil {
			return nil, ErrMaintenanceRequest
		}
		j.replayed, j.replayedSHA = replayed, digest
	}
	return slices.Clone(j.replayed), nil
}

// dataSHA256 covers every stage and refresh record in order.
func (j *maintenanceResumeJournal) dataSHA256() string {
	h := sha256.New()
	for _, files := range [][]enrollmentFileRecord{j.records, j.refreshes} {
		_, _ = fmt.Fprintf(h, "%d\n", len(files))
		for _, file := range files {
			_, _ = fmt.Fprintf(h, "%d\n", len(file.data))
			_, _ = h.Write(file.data)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Semantic replay only. Stage hashes place each refresh between concrete stage
// records without changing indexes.
func (j *maintenanceResumeJournal) replayRequests() ([]ParsedMaintenanceRequest, error) {
	fail := func() ([]ParsedMaintenanceRequest, error) { return nil, ErrMaintenanceRequest }
	if len(j.records) == 0 || len(j.refreshes) > 64 {
		return fail()
	}
	var first maintenanceResumeRecord
	var intent maintenanceResumeIntent
	if !decodeAutomationRecord(j.records[0].data, &first) || !decodeAutomationRecord(first.Payload, &intent) ||
		intent.Schema != "HostMaintenanceResumeIntentV1" {
		return fail()
	}
	initial, err := ParseMaintenanceRequest(intent.Request, first.RecordedAt)
	if err != nil || initial.review.Action != "restart" || initial.review.OperationID != j.operation ||
		initial.SHA256() != intent.RequestSHA256 {
		return fail()
	}
	result := []ParsedMaintenanceRequest{initial}
	previousHash, lastAt, lastStage := maintenanceDigest(j.records[0].data), first.RecordedAt, 0
	for _, file := range j.refreshes {
		var r maintenanceResumeRefresh
		if !decodeAutomationRecord(file.data, &r) || r.Schema != "HostMaintenanceResumeRefreshV1" ||
			r.OperationID != j.operation || r.BootID != j.bootID || r.PreviousSHA256 != previousHash ||
			r.PreviousRequestSHA256 != result[len(result)-1].SHA256() ||
			!maintenanceEngineTime(r.RecordedAt) || r.RecordedAt.Before(lastAt) {
			return fail()
		}
		stageIndex := -1
		for index, stage := range j.records {
			if maintenanceDigest(stage.data) == r.StageSHA256 {
				stageIndex = index
				break
			}
		}
		if stageIndex < lastStage || stageIndex >= len(maintenanceResumeSteps)-1 {
			return fail()
		}
		var stage maintenanceResumeRecord
		if !decodeAutomationRecord(j.records[stageIndex].data, &stage) || r.RecordedAt.Before(stage.RecordedAt) {
			return fail()
		}
		if stageIndex+1 < len(j.records) {
			var nextStage maintenanceResumeRecord
			if !decodeAutomationRecord(j.records[stageIndex+1].data, &nextStage) || r.RecordedAt.After(nextStage.RecordedAt) {
				return fail()
			}
		}
		next, err := ParseMaintenanceRequest(r.Request, r.RecordedAt)
		if err != nil || next.SHA256() != r.RequestSHA256 || !validMaintenanceRefresh(result[len(result)-1], next, r.RecordedAt) {
			return fail()
		}
		result = append(result, next)
		previousHash, lastAt, lastStage = maintenanceDigest(file.data), r.RecordedAt, stageIndex
	}
	return result, nil
}

func (j *maintenanceResumeJournal) checkRefreshFiles(names map[string]bool) error {
	if len(j.refreshes) == 0 {
		return nil
	}
	for index, record := range j.refreshes {
		name := resumeRefreshName(index)
		if !names[name] || len(record.data) == 0 || len(record.data) > maxMaintenanceStopSealBytes {
			return ErrMaintenanceRequest
		}
		info, err := j.child.Lstat(name)
		if err != nil || !os.SameFile(info, record.identity) {
			return ErrMaintenanceRequest
		}
		raw, err := readEnrollmentFile(j.child, name, int64(len(record.data)))
		if err != nil || !bytes.Equal(raw, record.data) {
			return ErrMaintenanceRequest
		}
	}
	_, err := j.requests()
	return err
}

func (j *maintenanceResumeJournal) hasRequest(digest string) bool {
	if j == nil || j.revalidate() != nil {
		return false
	}
	requests, err := j.requests()
	if err != nil {
		return false
	}
	for _, request := range requests {
		if request.SHA256() == digest {
			return true
		}
	}
	return false
}

// Refresh records name the stage after which they were written. This ordering,
// rather than wall-clock equality, chooses the request that authorized a stage.
func (j *maintenanceResumeJournal) requestAtStage(index int) (ParsedMaintenanceRequest, error) {
	if j == nil || index < 0 || index >= len(j.records) || j.revalidate() != nil {
		return ParsedMaintenanceRequest{}, ErrMaintenanceRequest
	}
	requests, err := j.requests()
	if err != nil {
		return ParsedMaintenanceRequest{}, ErrMaintenanceRequest
	}
	selected := requests[0]
	for i, file := range j.refreshes {
		var refresh maintenanceResumeRefresh
		if !decodeAutomationRecord(file.data, &refresh) {
			return ParsedMaintenanceRequest{}, ErrMaintenanceRequest
		}
		for stage := 0; stage < index; stage++ {
			if refresh.StageSHA256 == maintenanceDigest(j.records[stage].data) {
				selected = requests[i+1]
				break
			}
		}
	}
	var record maintenanceResumeRecord
	if !decodeAutomationRecord(j.records[index].data, &record) || !selected.fresh(record.RecordedAt) {
		return ParsedMaintenanceRequest{}, ErrMaintenanceRequest
	}
	return selected, nil
}

func (j *maintenanceResumeJournal) recordRefresh(ctx context.Context, previous, next ParsedMaintenanceRequest, now time.Time) error {
	fail := func() error {
		if j != nil {
			j.failed = true
		}
		return ErrMaintenanceRequest
	}
	if j == nil || ctx == nil || ctx.Err() != nil || j.revalidate() != nil || len(j.refreshes) >= 64 ||
		len(j.records) == 0 || len(j.records) >= len(maintenanceResumeSteps) ||
		!maintenanceEngineTime(now) || !validMaintenanceRefresh(previous, next, now) {
		return fail()
	}
	requests, err := j.requests()
	if err != nil || requests[len(requests)-1].SHA256() != previous.SHA256() {
		return fail()
	}
	priorHash := maintenanceDigest(j.records[0].data)
	if len(j.refreshes) > 0 {
		priorHash = maintenanceDigest(j.refreshes[len(j.refreshes)-1].data)
	}
	request, err := json.Marshal(next.request)
	if err != nil {
		return fail()
	}
	r := maintenanceResumeRefresh{"HostMaintenanceResumeRefreshV1", j.operation, j.bootID, priorHash, previous.SHA256(),
		maintenanceDigest(j.records[len(j.records)-1].data), next.SHA256(), request, now}
	// Verify ordering before creating the record, not after discovering a
	// caller-supplied timestamp has crossed a stage or request deadline.
	var stage maintenanceResumeRecord
	if !decodeAutomationRecord(j.records[len(j.records)-1].data, &stage) || now.Before(stage.RecordedAt) {
		return fail()
	}
	if len(j.refreshes) > 0 {
		var prior maintenanceResumeRefresh
		if !decodeAutomationRecord(j.refreshes[len(j.refreshes)-1].data, &prior) || now.Before(prior.RecordedAt) {
			return fail()
		}
	}
	name := resumeRefreshName(len(j.refreshes))
	if writeStageRecord(j.child, name, r) != nil {
		return fail()
	}
	raw, err := json.Marshal(r)
	info, statErr := j.child.Lstat(name)
	if err != nil || statErr != nil {
		return fail()
	}
	j.refreshes = append(j.refreshes, enrollmentFileRecord{data: raw, identity: info})
	if j.revalidate() != nil || ctx.Err() != nil {
		return fail()
	}
	return nil
}

// Refresh must happen before the previous request expires. A newly observed
// generation may continue the same live acquisition; it cannot adopt a gap.
// No native start deadline or mutation capability is changed here.
func (s *maintenanceResumeSession) refreshEnvelope(ctx context.Context, signed []byte) error {
	if s == nil {
		return ErrMaintenanceRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() error { s.failed = true; return ErrMaintenanceRequest }
	if ctx == nil || ctx.Err() != nil || s.checkLocal(ctx) != nil || s.journal == nil ||
		len(s.journal.records) == 0 || len(s.journal.records) >= len(maintenanceResumeSteps) {
		return fail()
	}
	next, err := VerifyMaintenanceEnvelope(s.root, s.pin, signed, walltime.Now())
	previous := s.request
	if err != nil || !validMaintenanceRefresh(previous, next, walltime.Now()) ||
		!next.matchesEnrollment(s.native.proof, s.enrollment) {
		return fail()
	}
	// The old cloud generation may already have been renewed. Local custody
	// stays pinned while the new generation is independently authenticated.
	owner, err := observeEnrolledMaintenanceRequest(ctx, s.root, next, s.pin, s.metadata, s.api)
	if err != nil || s.checkLocal(ctx) != nil || !owner.fresh(s.native.proof.Configuration().Control, walltime.Now()) ||
		!validMaintenanceRefresh(previous, next, walltime.Now()) {
		return fail()
	}
	if s.journal.recordRefresh(ctx, previous, next, walltime.Now()) != nil {
		return fail()
	}
	if !validMaintenanceRefresh(previous, next, walltime.Now()) {
		return fail()
	}
	s.request = next
	if s.checkLocal(ctx) != nil {
		return fail()
	}
	owner, err = observeEnrolledMaintenanceRequest(ctx, s.root, next, s.pin, s.metadata, s.api)
	if err != nil || s.checkLocal(ctx) != nil || !owner.fresh(s.native.proof.Configuration().Control, walltime.Now()) {
		return fail()
	}
	return nil
}
