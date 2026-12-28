// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
	"golang.org/x/crypto/ssh"
)

func TestPublicOriginalRestartPreservesAmbiguousStopThroughSDK(t *testing.T) {
	runMaintenancePreviewSDK(t, 1, true, "maintenance-power-uncertain")
}

// Failure-only diagnostics retain stage names and deadlines without dumping
// signed requests, credentials, provider payloads or the complete history.
func logMaintenanceRestartSDKJournal(t *testing.T, directory, prefix string) {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Log("maintenance journal listing:", err)
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || (!strings.HasSuffix(name, "-intent.json") &&
			!strings.HasSuffix(name, "-outcome.json") && name != prefix+"intent.json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(directory, name))
		var record struct {
			Schema, Kind                            string
			Succeeded, TransportSucceeded           *bool
			IntendedAt, RecordedAt, ValidUntil      time.Time
			Admission, SignedCommand, SignedRequest []byte
		}
		if err != nil || json.Unmarshal(raw, &record) != nil {
			t.Log("unreadable maintenance record:", name, err)
			continue
		}
		var admission struct{ ValidUntil time.Time }
		var envelope hostoperation.MaintenanceCommandEnvelope
		var command hostoperation.MaintenanceCommand
		var requestEnvelope hostoperation.MaintenanceEnvelope
		var request hostoperation.MaintenanceRequest
		var lock struct{ HeartbeatAt, LeaseUntil *time.Time }
		_ = json.Unmarshal(record.Admission, &admission)
		if json.Unmarshal(record.SignedCommand, &envelope) == nil {
			_ = json.Unmarshal(envelope.Command, &command)
		}
		if json.Unmarshal(record.SignedRequest, &requestEnvelope) == nil && json.Unmarshal(requestEnvelope.Request, &request) == nil {
			_ = json.Unmarshal(request.Lock, &lock)
		}
		succeeded := "unknown"
		if record.Succeeded != nil {
			succeeded = fmt.Sprint(*record.Succeeded)
		}
		t.Logf("maintenance record %s: schema=%s command=%s succeeded=%s intended=%s recorded=%s deadline=%s admissionDeadline=%s commandDeadline=%s",
			strings.TrimPrefix(name, prefix), record.Schema, command.Kind, succeeded, record.IntendedAt, record.RecordedAt,
			record.ValidUntil, admission.ValidUntil, command.ValidUntil)
		if !request.IssuedAt.IsZero() {
			t.Logf("maintenance request bounds: issued=%s deadline=%s heartbeat=%v lease=%v", request.IssuedAt, request.ValidUntil, lock.HeartbeatAt, lock.LeaseUntil)
		}
	}
}

// A protocol peer, not a replacement for the production controller or native
// host tests. Every provider proof is computed by the public coordinator from
// the actual generation-pinned payloads installed here.
func serveMaintenanceSDKHost(t *testing.T, raw net.Conn, cfg *ssh.ServerConfig, f maintenanceSessionFixture, c *ReadClient, path string, peer *maintenanceSDKRestartPeer, resume bool) error {
	defer func() { _ = raw.Close() }()
	// An open restart stream may last up to 30 minutes (owner decision
	// 2026-12-05); a live-speed restart's preparation outlasts five.
	_ = raw.SetDeadline(time.Now().Add(vmmaintenance.MaxRestartDuration))
	conn, channels, requests, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	go ssh.DiscardRequests(requests)
	incoming, ok := <-channels
	if !ok || incoming.ChannelType() != "session" {
		return errors.New("maintenance preparation session")
	}
	ch, requests, err := incoming.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = ch.Close() }()
	exec, ok := <-requests
	var commandLine struct{ Command string }
	if !ok || exec.Type != "exec" || ssh.Unmarshal(exec.Payload, &commandLine) != nil {
		return errors.New("maintenance preparation command")
	}
	b := f.h.basis
	agentCommand := "run-maintenance-session"
	if resume {
		agentCommand = "run-maintenance-resume-session"
	}
	expected := "/usr/bin/sudo -n -- " + b.source.inputs.StackDirectory + "/.release-" + b.source.inputs.Executor.BundleSHA256 +
		"/ctrldb-agent " + agentCommand + " --stack " + b.source.inputs.StackDirectory + " --session-key-sha256 " + b.boot.grant.SessionKeySHA256()
	parts := strings.SplitN(commandLine.Command, " && ", 2)
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "/usr/bin/sudo -n -- ") || !strings.Contains(parts[0], "/ctrldb-agent control-read --target ") || parts[1] != expected {
		return errors.New("maintenance preparation preflight")
	}
	rawTarget, err := base64.StdEncoding.DecodeString(parts[0][strings.LastIndex(parts[0], " ")+1:])
	var target hosttransport.ControlReadTarget
	if err != nil || json.Unmarshal(rawTarget, &target) != nil || f.access.ControlRead == nil || target != *f.access.ControlRead {
		return errors.New("maintenance preparation attached identity")
	}
	if err := exec.Reply(true, nil); err != nil {
		return err
	}
	body, err := hostoperation.ReadMaintenanceMessage(ch, hostoperation.MaxMaintenanceEnvelopeBytes)
	var envelope hostoperation.MaintenanceEnvelope
	var request hostoperation.MaintenanceRequest
	if err != nil || !canonicalGrowthRecord(body, &envelope) || !canonicalGrowthRecord(envelope.Request, &request) ||
		!ed25519.Verify(f.key.Public().(ed25519.PublicKey), hostoperation.MaintenanceSigningBytes(envelope.Request), envelope.Signature) {
		return errors.New("maintenance preparation signed admission")
	}
	if _, err := hostoperation.ParseMaintenanceRequest(envelope.Request, f.clock()); err != nil {
		return err
	}
	challenge := hostoperation.MaintenanceChallenge{Schema: "HostMaintenanceChallengeV1", OperationID: f.h.review.OperationID,
		RequestSHA256: backupHash(envelope.Request), Nonce: strings.Repeat("9", 64), IssuedAt: f.clock(), ValidUntil: request.ValidUntil}
	if resume {
		challenge.Schema = "HostMaintenanceResumeChallengeV1"
		challenge.Nonce = strings.Repeat("8", 64)
	}
	challengeRaw, _ := json.Marshal(challenge)
	if err := hostoperation.WriteMaintenanceMessage(ch, challengeRaw, 4096); err != nil {
		return err
	}
	previous := backupHash(challengeRaw)
	var paused hostmongo.PBMPITRMaintenanceState
	var input hostoperation.PITRVerificationInput
	var providerJournal string
	for sequence := uint64(1); ; sequence++ {
		raw, err := hostoperation.ReadMaintenanceMessage(ch, hostoperation.MaxMaintenanceCommandBytes)
		if err != nil {
			return nil // Controller failure closes the peer; assertions inspect the durable outcome.
		}
		verify := hostoperation.VerifyMaintenanceCommand
		if resume {
			verify = hostoperation.VerifyMaintenanceResumeCommand
		}
		command, digest, err := verify(raw, f.key.Public().(ed25519.PublicKey), f.clock())
		if err != nil || command.Sequence != sequence || command.PreviousSHA256 != previous ||
			command.OperationID != f.h.review.OperationID || command.RequestSHA256 != backupHash(envelope.Request) ||
			command.ChallengeNonce != challenge.Nonce {
			return errors.New("maintenance preparation command chain")
		}
		prefix := "deployment-vm-maintenance-" + f.approval.Scope().OperationID + "-host"
		if resume {
			prefix += "-resume"
		}
		intentRaw, err := os.ReadFile(filepath.Join(b.source.directory.Path(), fmt.Sprintf("%s.command-%06d-intent.json", prefix, sequence)))
		var intent struct{ SignedCommand []byte }
		if err != nil || json.Unmarshal(intentRaw, &intent) != nil || string(intent.SignedCommand) != string(raw) {
			return errors.New("maintenance command lacks durable intent")
		}
		t.Log("public restart host command:", command.Kind, time.Now().UTC().Format("15:04:05"))
		if command.Kind == "finish" {
			if resume {
				liveHostCommandDelay("resume-finish")
			}
			_, err := ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
			return err
		}
		liveHostCommandDelay(command.Kind)
		at := f.clock()
		result := hostoperation.MaintenanceCommandResult{Schema: "HostMaintenanceCommandResultV1", OperationID: command.OperationID,
			RequestSHA256: command.RequestSHA256, ChallengeNonce: command.ChallengeNonce, Sequence: sequence,
			CommandSHA256: digest, Kind: command.Kind, CompletedAt: at}
		if resume {
			result.Schema = "HostMaintenanceResumeCommandResultV1"
		}
		var receipt any
		if resume && command.Kind != "refresh" {
			receipt, err = peer.respond(t, f, c, path, command)
			if err != nil {
				return err
			}
			result.CompletedAt = f.clock()
		} else {
			switch command.Kind {
			case "begin":
				receipt = hostoperation.MaintenanceIntent{Schema: "HostMaintenanceIntentV1", OperationID: f.h.review.OperationID,
					Action: f.h.review.Action, RequestSHA256: backupHash(envelope.Request), AuthorizationSHA256: b.boot.grant.SHA256(),
					LockGeneration: request.LockGeneration, RequestLockGeneration: request.LockGeneration,
					AutomationRecordsSHA256: f.h.review.ServiceEvidenceSHA256, CreatedAt: at}
			case "pause-pitr":
				paused = hostmongo.PBMPITRMaintenanceState{Storage: hostmongo.PBMStorageSnapshot{ConfigID: strings.Repeat("1", 24),
					DocumentSHA256: strings.Repeat("c", 64), ConfigurationSHA256: b.boot.storage.SHA256(),
					ManifestSHA256: b.boot.grant.Configuration().ManifestSHA256, Epoch: hostmongo.Timestamp{Seconds: 10},
					ClusterTime: hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: 1}, ObservedAt: at}}
				receipt = paused
			case "drain-pitr":
				bytesFixture := installMaintenanceRecoveryBytesSDK(t, c, f.h, path)
				peer.bytes = bytesFixture
				input = bytesFixture.input
				at = f.clock()
				result.CompletedAt = at
				input.Window.ObservedAt, input.Window.Backup.ObservedAt = at, at
				input.Window.ClusterTime = hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: 1}
				drainedPause := paused
				drainedPause.Storage.ObservedAt, drainedPause.Storage.ClusterTime = at, input.Window.ClusterTime
				peer.drained = hostmongo.PBMPITRDrainObservation{Paused: drainedPause, Window: input.Window, ObservedAt: at}
				receipt = peer.drained
			case "bridge-pitr":
				input.Window.ObservedAt, input.Window.Backup.ObservedAt = at, at
				input.Window.ClusterTime = hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: 1}
				input.Bridge.ObservedAt, input.Bridge.Backup.ObservedAt = at, at
				peer.input = input
				receipt = input
			case "pitr-bytes", "route-bytes", "provider-boundary":
				if !json.Valid(command.Payload) {
					return errors.New("missing real provider proof")
				}
				hash := backupHash(command.Payload)
				receipt = struct {
					SHA256 string `json:"sha256"`
				}{hash}
				if command.Kind == "provider-boundary" {
					providerJournal = hash
				}
			case "stop-services":
				stopped := maintenanceStoppedServicesFixture(f, at, command.ValidUntil.Truncate(time.Second))
				stopped.ProviderBoundarySHA256 = providerJournal
				peer.services = stopped
				receipt = stopped
			case "stop-engine":
				peer.stoppedEngine = maintenanceStoppedEngineFixture(f, at)
				receipt = peer.stoppedEngine
			case "refresh":
				var nextEnvelope hostoperation.MaintenanceEnvelope
				var next hostoperation.MaintenanceRequest
				if !canonicalGrowthRecord(command.Payload, &nextEnvelope) || !canonicalGrowthRecord(nextEnvelope.Request, &next) ||
					!ed25519.Verify(f.key.Public().(ed25519.PublicKey), hostoperation.MaintenanceSigningBytes(nextEnvelope.Request), nextEnvelope.Signature) {
					return errors.New("maintenance refresh signature")
				}
				record := hostoperation.MaintenanceRefreshRecord{Schema: "HostMaintenanceRefreshV1", OperationID: f.h.review.OperationID,
					ApprovalSHA256: request.ApprovalSHA256, AcquisitionSHA256: request.AcquisitionSHA256,
					PreviousRequestSHA256: backupHash(envelope.Request), RequestSHA256: backupHash(nextEnvelope.Request),
					PreviousLockSHA256: backupHash(request.Lock), LockSHA256: backupHash(next.Lock),
					PreviousGeneration: request.LockGeneration, LockGeneration: next.LockGeneration, RecordedAt: at}
				receipt, _ = json.Marshal(record)
				if resume {
					peer.renewedAt = at
					hash := backupHash(command.Payload)
					peer.refreshes = append(peer.refreshes, hash)
					receipt = struct {
						SHA256 string `json:"sha256"`
					}{hash}
				}
				result.RequestSHA256 = backupHash(nextEnvelope.Request)
				envelope, request = nextEnvelope, next
			default:
				return errors.New("unexpected maintenance preparation command")
			}
		}
		result.Receipt, err = json.Marshal(receipt)
		if err != nil {
			return err
		}
		body, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if err := hostoperation.WriteMaintenanceMessage(ch, body, 32768); err != nil {
			return err
		}
		previous = backupHash(body)
	}
}

// assertMaintenanceDRCatchUpBeforeBridge requires the restart's DR catch-up to
// finish after the drain and before the bridge command: the bridged window
// must still be under 30 s old when the stored chunk is verified (live
// attempt 166 refused at PITR bytes with the catch-up between them).
func assertMaintenanceDRCatchUpBeforeBridge(t *testing.T, directory, prefix string) {
	t.Helper()
	var outcome struct {
		Succeeded  bool
		RecordedAt time.Time
	}
	raw, err := os.ReadFile(filepath.Join(directory, prefix+"dr-catch-up-outcome.json"))
	if err != nil || json.Unmarshal(raw, &outcome) != nil || !outcome.Succeeded || outcome.RecordedAt.IsZero() {
		t.Fatal("restart lacks a successful DR catch-up outcome", err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	completed := map[string]time.Time{}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix+"command-") || !strings.HasSuffix(name, "-receipt.json") {
			continue
		}
		var receipt struct {
			Kind        string    `json:"kind"`
			CompletedAt time.Time `json:"completedAt"`
		}
		raw, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil || json.Unmarshal(raw, &receipt) != nil {
			t.Fatal("unreadable maintenance receipt", name, err)
		}
		if receipt.Kind == "drain-pitr" || receipt.Kind == "bridge-pitr" {
			if _, seen := completed[receipt.Kind]; seen {
				t.Fatal("repeated maintenance command", receipt.Kind)
			}
			completed[receipt.Kind] = receipt.CompletedAt
		}
	}
	drained, bridged := completed["drain-pitr"], completed["bridge-pitr"]
	if drained.IsZero() || bridged.IsZero() || outcome.RecordedAt.Before(drained) || outcome.RecordedAt.After(bridged) {
		t.Fatal("DR catch-up is not between the drain and the bridge", drained, outcome.RecordedAt, bridged)
	}
}
