// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"go.mongodb.org/mongo-driver/v2/bson"
	"golang.org/x/crypto/ssh"
)

// restoreHostPeer serves a restore rehearsal target's session as its host
// agent would: ownership acknowledgements, initialization, the copied-backup
// storage chain, then the base and point-in-time restores of the reviewed
// backup, each verified against its signed permit and reported with the
// restore's dispatch, progress and canary read-back. lastWrite is the
// reviewed base backup's last write (Unix seconds).
func restoreHostPeer(lastWrite uint32) deploymentApplySessionPeer {
	return func(conn net.Conn, server *ssh.ServerConfig, enrollment hostoperation.SessionEnrollmentInput) error {
		public := ed25519.PublicKey(enrollment.PublicKey)
		return servePreparedHostSession(conn, server, enrollment.RunnerInput, public, func(channel io.ReadWriter, input hostoperation.ValidatedRunnerInput, request hostoperation.Request, claim string) error {
			sequence := uint64(0)
			var storageChain hostoperation.PBMStorageStepChain
			var storagePrior hostoperation.PBMStorageStepReceipt
			var base *hostoperation.RestoreRehearsalReceipt
			result := func(kind string, receipt []byte) error {
				raw, _ := json.Marshal(struct {
					Schema    string          `json:"schema"`
					Kind      string          `json:"kind"`
					Receipt   json.RawMessage `json:"receipt"`
					Succeeded bool            `json:"succeeded"`
					Terminal  bool            `json:"terminal"`
				}{"HostControllerProtectionResultV1", kind, receipt, true, false})
				return writeTestControllerFrame(channel, hostoperation.ControllerFrame{Kind: "protection-result", Document: raw})
			}
			for {
				frame, err := readTestControllerFrame(channel)
				if err != nil {
					if errors.Is(err, io.EOF) && base != nil {
						return nil
					}
					return fmt.Errorf("restore peer after %d proofs: %w", sequence, err)
				}
				if len(frame.Signature) != ed25519.SignatureSize || !ed25519.Verify(public, frame.Document, frame.Signature) {
					return errors.New("unsigned restore command")
				}
				switch frame.Kind {
				case "ownership":
					sequence++
					var proof hostoperation.ControllerOwnershipProof
					if json.Unmarshal(frame.Document, &proof) != nil || proof.ClaimSHA256 != claim || proof.Sequence != sequence {
						return errors.New("ownership binding")
					}
					ack, _ := json.Marshal(hostoperation.ControllerOwnershipAcknowledgement{Schema: "HostControllerOwnershipRecordedV1", ClaimSHA256: claim, Sequence: sequence, ProofSHA256: backupHash(frame.Document)})
					if err := writeTestControllerFrame(channel, hostoperation.ControllerFrame{Kind: "ownership-recorded", Document: ack}); err != nil {
						return err
					}
					if sequence == 1 {
						if err := writeTestHostInitialization(channel, request, claim); err != nil {
							return err
						}
						ready, _ := json.Marshal(struct {
							Schema      string `json:"schema"`
							ClaimSHA256 string `json:"claimSHA256"`
						}{"HostControllerProtectionReadyV1", claim})
						if err := writeTestControllerFrame(channel, hostoperation.ControllerFrame{Kind: "protection-ready", Document: ready}); err != nil {
							return err
						}
					}
				case "storage":
					receipt, err := testApplyProtectionReceipt(frame, input, request, nil, storagePrior)
					if err != nil {
						return err
					}
					verified, err := hostoperation.VerifyPBMStorageStepPermit(public, frame.Document, frame.Signature, time.Now().UTC())
					if err != nil {
						return err
					}
					desired, err := host.RenderProvisionedPBMStorage(input.Configuration())
					if err != nil {
						return err
					}
					if storageChain, err = storageChain.AcceptReceipt(verified, receipt, desired, verified.Permit().Protection.Request, backupHash(public), time.Now().UTC()); err != nil {
						return err
					}
					if err := json.Unmarshal(receipt, &storagePrior); err != nil {
						return err
					}
					if err := result("storage", receipt); err != nil {
						return err
					}
				case "restore-base", "restore-pitr":
					if !storageChain.Complete() || (frame.Kind == "restore-pitr") != (base != nil) {
						return errors.New("restore ordering")
					}
					verified, err := hostoperation.VerifyRestoreRehearsalPermit(public, frame.Document, frame.Signature, time.Now().UTC())
					if err != nil {
						return err
					}
					permit := verified.Permit()
					if permit.Request.ClaimSHA256 != claim || permit.Kind != frame.Kind {
						return errors.New("restore permit binding")
					}
					receipt := restorePeerReceipt(permit, claim, lastWrite)
					raw, err := json.Marshal(receipt)
					if err != nil {
						return err
					}
					// The host checks its own report against the permit first.
					if err := verified.ValidateRestoreReceipt(raw, true); err != nil {
						return fmt.Errorf("restore peer %s receipt: %w", frame.Kind, err)
					}
					if frame.Kind == "restore-base" {
						base = &receipt
					}
					if err := result(frame.Kind, raw); err != nil {
						return err
					}
				default:
					return fmt.Errorf("unexpected restore command %s", frame.Kind)
				}
			}
		})
	}
}

// restorePeerReceipt is what the target reports after a dispatched restore
// completed and its canaries were read back: the base restore resyncs first
// and recovers to the backup's last write; the point-in-time restore recovers
// to the permit's second. The copied window ends one minute ago.
func restorePeerReceipt(permit hostoperation.RestoreRehearsalPermit, claim string, lastWrite uint32) hostoperation.RestoreRehearsalReceipt {
	// Dispatched after the permit was observed; the restore takes a second.
	now := time.Now().UTC()
	time.Sleep(1100 * time.Millisecond)
	completed := time.Now().UTC()
	dispatch := func(q hostmongo.RestoreRequest) hostmongo.RestoreDispatchReceipt {
		oid := bson.NewObjectID()
		raw, name, err := hostmongo.RestoreCommandDocument(oid, now.Unix(), q)
		if err != nil {
			return hostmongo.RestoreDispatchReceipt{}
		}
		sum := sha256.Sum256(raw)
		return hostmongo.RestoreDispatchReceipt{Intent: hostmongo.RestoreCommandIntent{Kind: q.Kind, CommandID: oid.Hex(), Name: name, BackupName: q.BackupName, OplogSeconds: q.OplogSeconds, DocumentSHA256: hex.EncodeToString(sum[:]), Timestamp: now.Unix()}, Dispatched: true, Acknowledged: true, ReadbackVerified: true}
	}
	backup := hostmongo.BackupSnapshot{Name: permit.BackupName, LastWrite: hostmongo.Timestamp{Seconds: lastWrite, Increment: 1}}
	r := hostoperation.RestoreRehearsalReceipt{Schema: "HostRestoreRehearsalV1", ClaimSHA256: claim, Kind: permit.Kind, Backup: backup,
		Window:       &hostmongo.PITRWindow{Backup: backup, End: hostmongo.Timestamp{Seconds: uint32(now.Unix() - 60), Increment: 1}},
		DispatchedAt: now, CompletedAt: completed, RecoverySecs: int64(completed.Sub(now).Seconds()), Verified: true}
	point := int64(lastWrite)
	if permit.Kind == "restore-base" {
		resync := dispatch(hostmongo.RestoreRequest{Kind: "resync"})
		r.Resync = &resync
	} else {
		point = int64(permit.OplogSeconds)
	}
	r.Restore = dispatch(hostmongo.RestoreRequest{Kind: "restore", BackupName: permit.BackupName, OplogSeconds: permit.OplogSeconds})
	i := r.Restore.Intent
	r.Progress = hostmongo.RestoreProgress{Name: i.Name, CommandID: i.CommandID, Backup: permit.BackupName, Status: "done", PITR: int64(permit.OplogSeconds), Terminal: true, Found: true, ObservedAt: completed}
	newest := time.Unix(point-60, 0).UTC()
	r.Canaries = hostmongo.CanaryObservation{Newest: newest.Format(time.RFC3339), NewestAt: newest, Count: 9, ObservedAt: completed}
	return r
}
