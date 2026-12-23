// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

var errMaintenanceDRCatchUp = errors.New("VM maintenance DR copy catch-up did not complete; the host fence and every record are preserved")

// The deployment's DR copy runs hourly, and the host's PITR pause writes the
// final chunk after the last scheduled run, so the paused route can never be
// complete in DR without one more run (live attempt 163, 17 Dec 2026). Owner
// decision 17 Dec 2026 ("copy on demand"): after the host has paused and
// drained PITR, the restart runs the deployment's own transfer job once,
// follows that run to success, and only then verifies the stored chunk and
// requires the whole route in DR as before. A run already in progress is
// first allowed to finish; nothing is retried.
const maintenanceDRCatchUpWait = 10 * time.Minute

// maintenanceDRCatchUpPoll is the wait between transfer observations; package
// tests shorten it.
var maintenanceDRCatchUpPoll = 5 * time.Second

// maintenanceDRCatchUpOps isolates the provider reads, the bounded wait and the
// single recorded run dispatch.
type maintenanceDRCatchUpOps struct {
	now  func() time.Time
	wait func(time.Duration) error
	read func(drTransferReadTarget) (json.RawMessage, error)
	// run records intent, dispatches the job's run once and records the raw
	// response. It never retries.
	run func(job string) ([]byte, error)
}

type maintenanceDRTransferOperation struct {
	Name     string          `json:"name"`
	Done     bool            `json:"done"`
	Error    json.RawMessage `json:"error"`
	Metadata struct {
		Status          string `json:"status"`
		TransferJobName string `json:"transferJobName"`
		Counters        struct {
			Failed string `json:"objectsFromSourceFailed"`
		} `json:"counters"`
	} `json:"metadata"`
}

// catchUpMaintenanceDRCopy returns the name of the verified run it started.
// Refusals are numbered in source order ("DR catch-up step N").
func catchUpMaintenanceDRCopy(ops maintenanceDRCatchUpOps, job string, deadline time.Time) (string, error) {
	fail := func(step int) (string, error) {
		return "", refusalError{errMaintenanceDRCatchUp, "DR catch-up step " + strconv.Itoa(step)}
	}
	if ops.now == nil || ops.wait == nil || ops.read == nil || ops.run == nil || !drTransferJobName.MatchString(job) || !ops.now().Before(deadline) {
		return fail(1)
	}
	raw, err := ops.read(drTransferReadTarget{Kind: "job", Name: job})
	var current struct {
		Name, Status, LatestOperationName string
	}
	if err != nil || json.Unmarshal(raw, &current) != nil || current.Name != job || current.Status != "ENABLED" {
		return fail(2)
	}
	// observe reads one operation of this job.
	observe := func(name string) (maintenanceDRTransferOperation, bool) {
		var op maintenanceDRTransferOperation
		raw, err := ops.read(drTransferReadTarget{Kind: "operation", Name: name})
		return op, err == nil && json.Unmarshal(raw, &op) == nil && op.Name == name && op.Metadata.TransferJobName == job
	}
	// finished waits for one operation to end; it reports the final state.
	finished := func(name string) (maintenanceDRTransferOperation, bool) {
		for {
			op, ok := observe(name)
			if !ok || op.Done {
				return op, ok
			}
			if !ops.now().Add(maintenanceDRCatchUpPoll).Before(deadline) || ops.wait(maintenanceDRCatchUpPoll) != nil {
				return op, false
			}
		}
	}
	if current.LatestOperationName != "" {
		// A scheduled run still copying would make a second run conflict; let
		// it end first. Its outcome does not matter: the new run copies
		// whatever is missing.
		if !drTransferOperation.MatchString(current.LatestOperationName) {
			return fail(3)
		}
		if _, ok := finished(current.LatestOperationName); !ok {
			return fail(4)
		}
	}
	if !ops.now().Before(deadline) {
		return fail(5)
	}
	raw, err = ops.run(job)
	var started struct {
		Name string `json:"name"`
	}
	if err != nil || json.Unmarshal(raw, &started) != nil || !drTransferOperation.MatchString(started.Name) || started.Name == current.LatestOperationName {
		return fail(6)
	}
	op, ok := finished(started.Name)
	if !ok {
		return fail(7)
	}
	if op.Error != nil || op.Metadata.Status != "SUCCESS" || (op.Metadata.Counters.Failed != "" && op.Metadata.Counters.Failed != "0") {
		return fail(8)
	}
	return started.Name, nil
}

// drTransfer reads the original apply's verified DR transfer record. It is
// read on demand and not added to the sealed source files.
func (s *diskGrowthSource) drTransfer() (DeploymentDRTransfer, bool) {
	var record DeploymentDRTransfer
	if s == nil || !growthOperationPattern.MatchString(s.completion.OperationID) {
		return record, false
	}
	raw, err := s.directory.ReadRecord("deployment-storage-admission-"+s.completion.OperationID+".dr-transfer-created.json", control.MaxEnvelopeBytes)
	if err != nil || decodeVersionJSON(raw, &record) != nil || record.Schema != "DeploymentDRTransferV2" ||
		!drTransferJobName.MatchString(record.Job) || backupHash(record.JobBody) != record.JobSHA256 {
		return DeploymentDRTransfer{}, false
	}
	var body struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(record.JobBody, &body) != nil || body.Name != record.Job {
		return DeploymentDRTransfer{}, false
	}
	return record, true
}

// catchUpDRCopy runs the session's DR catch-up once, after the host drained
// PITR and before it bridges the window to the stored chunk (that window must
// still be fresh when the chunk is verified). Intent, raw response and
// outcome are journaled; the host fence stays in place on every failure.
func (s *maintenanceControllerSession) catchUpDRCopy(c *ReadClient) error {
	if s == nil || c == nil || c.clock == nil {
		return errMaintenanceDRCatchUp
	}
	s.mu.Lock()
	ok := s.current() && s.drained != nil && s.bridged == nil && s.journal != nil
	h, ctx, journal := s.history, s.ctx, s.journal
	s.mu.Unlock()
	if !ok {
		return refusalError{errMaintenanceDRCatchUp, "DR catch-up session"}
	}
	return c.catchUpMaintenanceDR(ctx, h, journal, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.current() && ctx.Err() == nil
	})
}

// catchUpDRCopy copies the first chunk written after PITR resumed. The
// completion check requires every chunk of the recovered window in DR, and the
// hourly run would come too late. It runs between the chunk's own byte check,
// which needs the host's fresh window, and the route check.
func (s *maintenanceResumeController) catchUpDRCopy(c *ReadClient) error {
	if s == nil || c == nil || c.clock == nil {
		return errMaintenanceDRCatchUp
	}
	s.mu.Lock()
	ok := s.current() && s.recovered != nil && s.completionRecovery == nil
	ctx, journal := s.ctx, s.journal
	s.mu.Unlock()
	if !ok {
		return refusalError{errMaintenanceDRCatchUp, "DR catch-up session"}
	}
	return c.catchUpMaintenanceDR(ctx, s.parent.history, journal, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.current() && ctx.Err() == nil
	})
}

// catchUpMaintenanceDR runs the deployment's transfer job once per journal.
func (c *ReadClient) catchUpMaintenanceDR(ctx context.Context, h *originalVMMaintenanceHistory, journal *deploymentWriteJournalFiles, stillCurrent func() bool) error {
	if h == nil || h.basis == nil || h.basis.source == nil || journal == nil {
		return refusalError{errMaintenanceDRCatchUp, "DR catch-up session"}
	}
	if _, exists := journal.record("dr-catch-up-intent"); exists {
		return refusalError{errMaintenanceDRCatchUp, "DR catch-up session"}
	}
	transfer, ok := h.basis.source.drTransfer()
	if !ok {
		return refusalError{errMaintenanceDRCatchUp, "DR catch-up job record"}
	}
	account, project, number := h.review.Account, h.review.Project, h.review.ProjectNumber
	clock := func() time.Time { return c.clock().UTC() }
	ops := maintenanceDRCatchUpOps{
		now: clock,
		wait: func(d time.Duration) error {
			if waitMonitoring(ctx, d) != nil || !stillCurrent() {
				return errMaintenanceDRCatchUp
			}
			return nil
		},
		read: func(t drTransferReadTarget) (json.RawMessage, error) {
			t.Account, t.Project, t.ProjectNumber = account, project, number
			out, err := c.readDRTransfer(ctx, runner.Request{}, t)
			if err != nil {
				return nil, errMaintenanceDRCatchUp
			}
			return parseDRTransferRead(out, t)
		},
		run: func(job string) ([]byte, error) {
			id, err := newMonitoringRequestID()
			if err != nil {
				return nil, errMaintenanceDRCatchUp
			}
			body, err := json.Marshal(map[string]string{"projectId": project})
			if err != nil {
				return nil, errMaintenanceDRCatchUp
			}
			target := drTransferWriteTarget{Account: account, Project: project, Kind: "run", Name: job, RequestID: id, Body: body}
			if !target.valid() || !stillCurrent() || journal.write("dr-catch-up-intent", struct {
				Schema, ReviewSHA256, JobSHA256 string
				Target                          drTransferWriteTarget
				RecordedAt                      time.Time
			}{"VMMaintenanceDRCatchUpIntentV1", h.digest, transfer.JobSHA256, target, clock()}) != nil || !stillCurrent() {
				return nil, errMaintenanceDRCatchUp
			}
			dispatched := clock()
			raw, dispatchErr := c.mutateDRTransfer(ctx, target)
			// Record before judging the response or the session.
			if journal.write("dr-catch-up-response", struct {
				Schema, IntentSHA256     string
				Response                 json.RawMessage
				TransportSucceeded       bool
				DispatchedAt, ReceivedAt time.Time
			}{"VMMaintenanceDRCatchUpResponseV1", backupHash(journal.data("dr-catch-up-intent")), json.RawMessage(validJSONOrNull(raw)), dispatchErr == nil, dispatched, clock()}) != nil ||
				dispatchErr != nil || !stillCurrent() {
				return nil, errMaintenanceDRCatchUp
			}
			return raw, nil
		},
	}
	operation, err := catchUpMaintenanceDRCopy(ops, transfer.Job, clock().Add(maintenanceDRCatchUpWait))
	if _, dispatched := journal.record("dr-catch-up-intent"); dispatched {
		if journal.write("dr-catch-up-outcome", struct {
			Schema, Operation string
			Succeeded         bool
			RecordedAt        time.Time
		}{"VMMaintenanceDRCatchUpOutcomeV1", operation, err == nil, clock()}) != nil && err == nil {
			err = errMaintenanceDRCatchUp
		}
	}
	if err == nil && !stillCurrent() {
		err = errMaintenanceDRCatchUp
	}
	return err
}
