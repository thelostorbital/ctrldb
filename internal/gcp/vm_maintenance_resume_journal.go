// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/controllerkey"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func maintenanceJournalDigest(j *deploymentWriteJournalFiles) string {
	if j == nil {
		return ""
	}
	j.recordsMu.Lock()
	defer j.recordsMu.Unlock()
	if !maintenanceJournalUnchangedLocked(j) {
		return ""
	}
	digests := make(map[string]string, len(j.records))
	for name, record := range j.records {
		digests[name] = backupHash(record.data)
	}
	raw, err := json.Marshal(digests)
	if err != nil {
		return ""
	}
	return backupHash(raw)
}

func prepareMaintenanceResumeJournal(parent *maintenanceControllerSession, signed []byte, at, until time.Time) (*deploymentWriteJournalFiles, error) {
	if parent == nil || parent.ctx == nil || parent.ctx.Err() != nil || parent.failed || !parent.finished || !parent.resumeAttempted ||
		parent.powerStarted == nil || !parent.approval.ValidAt(at) || !iamValidUTC(at) || !iamValidUTC(until) ||
		!at.Before(until) || until.After(parent.until) || len(signed) == 0 || len(signed) > hostoperation.MaxMaintenanceEnvelopeBytes {
		return nil, errVMMaintenanceSession
	}
	digest := maintenanceJournalDigest(parent.journal)
	if !maintenanceNonzeroHash(digest) || len(parent.journal.data("provider-start-outcome")) == 0 ||
		len(parent.journal.data("provider-stop-outcome")) == 0 {
		return nil, errVMMaintenanceSession
	}
	directory := parent.journal.directory
	info, err := os.Lstat(directory.Path())
	if err != nil || !os.SameFile(info, parent.journal.directoryInfo) {
		return nil, errVMMaintenanceSession
	}
	prefix := "deployment-vm-maintenance-" + parent.approval.Scope().OperationID + "-host-resume"
	entries, err := os.ReadDir(directory.Path())
	if err != nil {
		return nil, errVMMaintenanceSession
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix+".") {
			return nil, errVMMaintenanceSession
		}
	}
	j := &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: prefix, records: map[string]deploymentLockJournalFile{}}
	if j.write("intent", struct {
		Schema, ApprovalSHA256, ReviewSHA256, PreparationJournalSHA256, ProviderStopSHA256, ProviderStartSHA256 string
		SignedRequest                                                                                           []byte
		IntendedAt, ValidUntil                                                                                  time.Time
	}{"VMMaintenanceResumeHostIntentV1", parent.approval.Scope().EnvelopeSHA256, parent.history.digest, digest,
		backupHash(parent.journal.data("provider-stop-outcome")), backupHash(parent.journal.data("provider-start-outcome")),
		bytes.Clone(signed), at, until}) != nil || maintenanceJournalDigest(parent.journal) != digest || parent.ctx.Err() != nil {
		return nil, errVMMaintenanceSession
	}
	if parent.recoveryPhase != nil && parent.recoveryPhase.credentialPrepared {
		evidence := parent.recoveryPhase.credentialEvidence
		if evidence == nil || !evidence.current() || j.write("credential-admission", struct{ Schema, JournalSHA256 string }{"VMMaintenanceCredentialEvidenceV1", evidence.digest}) != nil || !parent.credentialEvidenceUnchanged() {
			return nil, errVMMaintenanceSession
		}
	}
	return j, nil
}

func (s *maintenanceResumeController) exchange(kind string, payload []byte, until time.Time, validate func(context.Context, hostoperation.MaintenanceCommandResult) error) (hostoperation.MaintenanceCommandResult, error) {
	if s == nil {
		return hostoperation.MaintenanceCommandResult{}, errVMMaintenanceSession
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() (hostoperation.MaintenanceCommandResult, error) {
		s.failed = true
		if s.wire != nil {
			_ = s.wire.Close()
		}
		return hostoperation.MaintenanceCommandResult{}, errVMMaintenanceSession
	}
	if !s.current() || until.After(s.until) || until.After(s.requestUntil) ||
		(kind != "finish" && validate == nil) || (kind == "finish" && (validate != nil || !s.terminalValidated)) {
		return fail()
	}
	command, err := s.wire.DraftCommand(kind, payload, until)
	if err != nil {
		return fail()
	}
	raw, err := json.Marshal(command)
	if err != nil {
		return fail()
	}
	p := s.parent
	signature, err := controllerkey.Sign(p.key, p.history.basis.boot.grant.SessionKeySHA256(), hostoperation.MaintenanceResumeCommandSigningBytes(raw))
	if err != nil || s.ctx.Err() != nil {
		return fail()
	}
	signed, err := json.Marshal(hostoperation.MaintenanceCommandEnvelope{Schema: "HostMaintenanceResumeCommandEnvelopeV1", Command: raw, Signature: signature})
	if err != nil {
		return fail()
	}
	if _, _, err := hostoperation.VerifyMaintenanceResumeCommand(signed, p.public, p.clock().UTC()); err != nil {
		return fail()
	}
	prefix := fmt.Sprintf("command-%06d", command.Sequence)
	if s.journal.write(prefix+"-intent", struct {
		Schema, SessionIntentSHA256, ChallengeSHA256 string
		SignedCommand                                []byte
	}{"VMMaintenanceResumeHostCommandIntentV1", backupHash(s.journal.data("intent")), backupHash(s.journal.data("challenge")), signed}) != nil || !s.current() {
		return fail()
	}
	s.commandStarted = command.IssuedAt
	var result hostoperation.MaintenanceCommandResult
	var exchangeErr error
	if kind == "finish" {
		exchangeErr = s.wire.Finish(s.ctx, signed)
	} else {
		result, exchangeErr = s.wire.Exchange(s.ctx, signed, func(ctx context.Context, receipt hostoperation.MaintenanceCommandResult) error {
			if s.journal.write(prefix+"-receipt", receipt) != nil || !s.current() {
				return errVMMaintenanceSession
			}
			return validate(ctx, receipt)
		})
	}
	recordErr := s.journal.write(prefix+"-outcome", struct {
		Schema, CommandIntentSHA256 string
		Succeeded                   bool
		RecordedAt                  time.Time
	}{"VMMaintenanceResumeHostCommandOutcomeV1", backupHash(s.journal.data(prefix + "-intent")), exchangeErr == nil, p.clock().UTC()})
	if recordErr != nil || exchangeErr != nil || !s.current() {
		return fail()
	}
	if kind == "refresh" {
		var envelope hostoperation.MaintenanceEnvelope
		var request hostoperation.MaintenanceRequest
		if !canonicalGrowthRecord(command.Payload, &envelope) || !canonicalGrowthRecord(envelope.Request, &request) {
			return fail()
		}
		next, err := hostoperation.ParseMaintenanceRequest(envelope.Request, p.clock().UTC())
		if err != nil || !s.request.CanRefresh(next, p.clock().UTC()) {
			return fail()
		}
		s.request, s.requestUntil = next, request.ValidUntil
	}
	s.sequence = command.Sequence
	if kind == "finish" {
		s.finished = true
	}
	return result, nil
}
