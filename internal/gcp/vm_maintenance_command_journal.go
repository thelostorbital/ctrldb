// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/controllerkey"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

// This is private, live custody. Serialized journal bytes cannot reconstruct
// it. The owner monitor encloses its entire lifetime, including provider reads
// between commands. A concrete coordinator must validate each stage's receipt.
type maintenanceControllerSession struct {
	preparationCredential                     *maintenanceCredentialEvidence
	owner                                     *control.DeploymentOwnership
	recoveryPhase                             *maintenanceRecoveryPhase
	history                                   *originalVMMaintenanceHistory
	request                                   hostoperation.ParsedMaintenanceRequest
	sequence                                  uint64
	mu                                        sync.Mutex
	ctx                                       context.Context
	wire                                      *hosttransport.MaintenanceSession
	journal                                   *deploymentWriteJournalFiles
	approval                                  control.DeploymentApproval
	key                                       crypto.Signer
	public                                    ed25519.PublicKey
	clock                                     func() time.Time
	until, requestUntil, admissionUntil, last time.Time
	preparationUntil                          time.Time
	// refusal is the fixed name of the first step that refused, reported by
	// a failed restart (never provider text).
	refusal                         string
	failed, finished                bool
	fenceAcknowledged               bool
	paused                          *hostmongo.PBMPITRMaintenanceState
	drained                         *hostmongo.PBMPITRDrainObservation
	bridged                         *hostoperation.PITRVerificationInput
	pitrBytes                       *hostoperation.PITRByteVerification
	routeBytes                      *vmmaintenance.RouteBytes
	providerBoundary                *vmmaintenance.ProviderBoundary
	pitrRecordedAt, routeRecordedAt time.Time
	providerJournalSHA256           string
	servicesStopped                 *hostoperation.MaintenanceServicesStopped
	engineStopped                   *hostoperation.MaintenanceEngineStopped
	powerStopped, powerStarted      *instancePowerReadback
	powerStopRequest                string
	resumeAttempted                 bool
}

func prepareMaintenanceCommandJournal(directory control.StateDirectory, approval control.DeploymentApproval, signed, admission []byte, at, until time.Time) (*deploymentWriteJournalFiles, error) {
	if !approval.ValidAt(at) || !iamValidUTC(at) || !iamValidUTC(until) || !at.Before(until) || until.After(approval.ValidUntil()) || len(signed) == 0 || len(signed) > hostoperation.MaxMaintenanceEnvelopeBytes || len(admission) == 0 || len(admission) > 1<<20 || !json.Valid(admission) {
		return nil, errVMMaintenanceSession
	}
	if _, err := approval.ReviewedVMMaintenance(); err != nil {
		return nil, errVMMaintenanceSession
	}
	if _, err := control.NewStateDirectory(directory.Path()); err != nil {
		return nil, errVMMaintenanceSession
	}
	info, err := os.Lstat(directory.Path())
	if err != nil {
		return nil, errVMMaintenanceSession
	}
	prefix := "deployment-vm-maintenance-" + approval.Scope().OperationID + "-host"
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
		Schema                   string
		Approval                 json.RawMessage
		SignedRequest, Admission []byte
		IntendedAt, ValidUntil   time.Time
	}{"VMMaintenanceHostIntentV1", approval.JSON(), bytes.Clone(signed), bytes.Clone(admission), at, until}) != nil {
		return nil, errVMMaintenanceSession
	}
	return j, nil
}

// The callback runs inside the transport gate and must not call session methods.
// Persist even a semantically rejected receipt before returning its refusal.
// An uncertain write or result consumes the session and is never retried.
func (s *maintenanceControllerSession) exchange(kind string, payload []byte, until time.Time, validate func(context.Context, hostoperation.MaintenanceCommandResult) error) (hostoperation.MaintenanceCommandResult, error) {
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
	if !s.current() || (kind == "begin" && !s.last.Before(s.admissionUntil)) || (kind != "finish" && validate == nil) || (kind == "finish" && validate != nil) || until.After(s.requestUntil) || until.After(s.until) {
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
	signature, err := controllerkey.Sign(s.key, s.history.basis.boot.grant.SessionKeySHA256(), hostoperation.MaintenanceCommandSigningBytes(raw))
	if err != nil || s.ctx.Err() != nil {
		return fail()
	}
	signed, err := json.Marshal(hostoperation.MaintenanceCommandEnvelope{Schema: "HostMaintenanceCommandEnvelopeV1", Command: raw, Signature: signature})
	if err != nil {
		return fail()
	}
	if _, _, err := hostoperation.VerifyMaintenanceCommand(signed, s.public, s.clock().UTC()); err != nil {
		return fail()
	}
	prefix := fmt.Sprintf("command-%06d", command.Sequence)
	if s.journal.write(prefix+"-intent", struct {
		Schema, SessionIntentSHA256, ChallengeSHA256 string
		SignedCommand                                []byte
	}{"VMMaintenanceHostCommandIntentV1", backupHash(s.journal.records["intent"].data), backupHash(s.journal.records["challenge"].data), signed}) != nil || !s.current() || (kind == "begin" && !s.last.Before(s.admissionUntil)) {
		return fail()
	}
	var result hostoperation.MaintenanceCommandResult
	var exchangeErr error
	if kind == "finish" {
		exchangeErr = s.wire.Finish(s.ctx, signed)
	} else {
		result, exchangeErr = s.wire.Exchange(s.ctx, signed, func(ctx context.Context, observed hostoperation.MaintenanceCommandResult) error {
			if s.journal.write(prefix+"-receipt", observed) != nil || !s.current() {
				return errVMMaintenanceSession
			}
			return validate(ctx, observed)
		})
	}
	// No context gate before forensic recording: failed acknowledgements remain
	// auditable. This write can never grant a later command or release ownership.
	recordErr := s.journal.write(prefix+"-outcome", struct {
		Schema, CommandIntentSHA256 string
		Succeeded                   bool
		RecordedAt                  time.Time
	}{"VMMaintenanceHostCommandOutcomeV1", backupHash(s.journal.records[prefix+"-intent"].data), exchangeErr == nil, s.clock().UTC()})
	if recordErr != nil || exchangeErr != nil || !s.current() {
		return fail()
	}
	if kind == "refresh" {
		var envelope hostoperation.MaintenanceEnvelope
		var request hostoperation.MaintenanceRequest
		if !canonicalGrowthRecord(command.Payload, &envelope) || !canonicalGrowthRecord(envelope.Request, &request) {
			return fail()
		}
		parsed, err := hostoperation.ParseMaintenanceRequest(envelope.Request, s.clock().UTC())
		if err != nil {
			return fail()
		}
		s.request = parsed
		s.requestUntil = request.ValidUntil
	}
	s.sequence = command.Sequence
	if kind == "finish" {
		s.finished = true
	}
	return result, nil
}

func (s *maintenanceControllerSession) current() bool {
	if s == nil || s.failed || s.finished || s.ctx == nil || s.ctx.Err() != nil || s.wire == nil || s.clock == nil || s.journal == nil || s.key == nil || len(s.public) != ed25519.PublicKeySize {
		return false
	}
	now := s.clock().UTC()
	ok := !now.Before(s.last) && now.Before(s.until) && now.Before(s.requestUntil) && s.approval.ValidAt(now) && s.history != nil && s.history.current(now) && s.credentialEvidenceUnchanged() && maintenanceJournalUnchanged(s.journal)
	s.last = now
	return ok
}

func maintenanceJournalUnchanged(j *deploymentWriteJournalFiles) bool {
	if j == nil || !j.unchanged() {
		return false
	}
	entries, err := os.ReadDir(j.directory.Path())
	if err != nil {
		return false
	}
	names := make(map[string]bool, len(j.records))
	for kind := range j.records {
		names[j.prefix+"."+kind+".json"] = true
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), j.prefix+".") && !names[entry.Name()] {
			return false
		}
	}
	return true
}
