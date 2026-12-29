// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"time"
)

// BackupObservation carries host-reported progress or strict completion metadata.
// Neither grants mutation, certifies stored objects, nor permits lock release.
type BackupObservation struct {
	Schema      string                    `json:"schema"`
	ClaimSHA256 string                    `json:"claimSHA256"`
	Sequence    uint64                    `json:"sequence"`
	Progress    *hostmongo.BackupProgress `json:"progress,omitempty"`
	Completion  *hostmongo.BackupSnapshot `json:"completion,omitempty"`
	PITR        *hostmongo.PITRBridge     `json:"pitr,omitempty"`
	Window      *hostmongo.PITRWindow     `json:"window,omitempty"`
}

// BackupObservationState validates ordering only. Advance it only after durable
// persistence under original ownership; constructing it establishes no authority.
type BackupObservationState struct {
	sequence           uint64
	metadataID, status string
	observedAt         time.Time
	heartbeat          hostmongo.Timestamp
	complete           bool
	completion         hostmongo.BackupSnapshot
	bridge             bool
	bridgeEnd          hostmongo.Timestamp
	bridgeSize         int64
	window             bool
	pitr               hostmongo.PITRBridge
	pitrWindow         hostmongo.PITRWindow
}

// pitrChunkWait bounds the wait for the first oplog chunk after backup completion:
// one full configured span, plus the PBM agent's nomination and upload time (the
// same five minutes the monitoring PITR lag check allows).
func pitrChunkWait(desired host.PBMStorageConfiguration) time.Duration {
	return desired.PITRSpan() + 5*time.Minute
}

func (s BackupObservationState) WindowObserved() bool { return s.window }
func (s BackupObservationState) BridgeObserved() bool { return s.bridge }
func (s BackupObservationState) Complete() bool       { return s.complete }
func (s BackupObservationState) Failed() bool         { return s.status == "error" || s.status == "canceled" }
func (s BackupObservationState) Sequence() uint64     { return s.sequence }
func (s BackupObservationState) Next(raw []byte, claim string, receipt hostmongo.BackupDispatchReceipt, desired host.PBMStorageConfiguration, replica string, deadline, now time.Time) (BackupObservationState, error) {
	fail := func() (BackupObservationState, error) { return BackupObservationState{}, errControllerChannel }
	if s.window || s.Failed() || s.sequence >= 1024 || !hashPattern.MatchString(claim) || !receipt.Dispatched || !receipt.Acknowledged || !receipt.ReadbackVerified || hostmongo.VerifyBackupCommandIntent(receipt.Intent, desired) != nil || now.IsZero() || now.Location() != time.UTC || !now.Before(deadline) || len(raw) == 0 || len(raw) > 16384 {
		return fail()
	}
	var r BackupObservation
	if json.Unmarshal(raw, &r) != nil {
		return fail()
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(raw, canonical) || r.Schema != "HostControllerBackupObservationV1" || r.ClaimSHA256 != claim || r.Sequence != s.sequence+1 {
		return fail()
	}
	count := 0
	if r.Progress != nil {
		count++
	}
	if r.Completion != nil {
		count++
	}
	if r.PITR != nil {
		count++
	}
	if r.Window != nil {
		count++
	}
	if count != 1 || s.complete && r.PITR == nil && r.Window == nil || !s.complete && (r.PITR != nil || r.Window != nil) || s.bridge && r.Window == nil || !s.bridge && r.Window != nil {
		return fail()
	}
	next := s
	next.sequence = r.Sequence
	var observed time.Time
	if r.Window != nil {
		if !now.Before(s.completion.ObservedAt.Add(pitrChunkWait(desired))) || !r.Window.MatchesBackup(s.completion, replica, now) || r.Window.Chunks == 0 || backupTimestampBefore(r.Window.End, s.bridgeEnd) || r.Window.Bytes < s.bridgeSize {
			return fail()
		}
		observed = r.Window.ObservedAt
		next.window = true
		next.pitrWindow = *r.Window
	} else if r.PITR != nil {
		if !now.Before(s.completion.ObservedAt.Add(pitrChunkWait(desired))) || !r.PITR.MatchesBackup(s.completion, replica, now) {
			return fail()
		}
		observed = r.PITR.ObservedAt
		next.bridge = r.PITR.Found
		next.pitr = *r.PITR
		next.bridgeEnd, next.bridgeSize = r.PITR.End, r.PITR.Size
	} else if r.Progress != nil {
		p := r.Progress
		observed = p.ObservedAt
		if p.Backup != receipt.Intent.Backup || backupStatusRank(p.Status) < backupStatusRank(s.status) {
			return fail()
		}
		switch p.Status {
		case "not-observed":
			if s.metadataID != "" || p.MetadataID != "" || p.Heartbeat != (hostmongo.Timestamp{}) {
				return fail()
			}
		case "starting", "running", "dumpDone", "done", "error", "canceled":
			id, err := hex.DecodeString(p.MetadataID)
			if err != nil || len(id) != 12 || p.MetadataID == "000000000000000000000000" || hex.EncodeToString(id) != p.MetadataID || s.metadataID != "" && p.MetadataID != s.metadataID || p.Heartbeat.Seconds == 0 || int64(p.Heartbeat.Seconds) > observed.Unix()+30 || backupTimestampBefore(p.Heartbeat, s.heartbeat) {
				return fail()
			}
			if p.Status != "done" && p.Status != "error" && p.Status != "canceled" && int64(p.Heartbeat.Seconds) < observed.Unix()-60 {
				return fail()
			}
		default:
			return fail()
		}
		next.metadataID, next.status, next.heartbeat = p.MetadataID, p.Status, p.Heartbeat
	} else {
		c := r.Completion
		observed = c.ObservedAt
		if s.status != "done" || c.MetadataID != s.metadataID || c.Name != receipt.Intent.Backup.Name || c.OperationID != receipt.Intent.Backup.OperationID || c.ConfigurationSHA256 != desired.SHA256() || !hashPattern.MatchString(c.MetadataSHA256) || c.Size <= 0 || c.StartedAt.Location() != time.UTC || c.CompletedAt.Location() != time.UTC || c.StartedAt.Unix() < receipt.Intent.Timestamp || c.CompletedAt.Before(c.StartedAt) || c.CompletedAt.After(observed) || c.FirstWrite.Seconds == 0 || c.LastWrite.Seconds == 0 || backupTimestampBefore(c.LastWrite, c.FirstWrite) || int64(c.LastWrite.Seconds) > observed.Unix()+30 {
			return fail()
		}
		next.complete = true
		next.completion = *c
	}
	if observed.IsZero() || observed.Location() != time.UTC || observed.Unix() < receipt.Intent.Timestamp || observed.After(now) || now.Sub(observed) > 30*time.Second || !s.observedAt.IsZero() && !observed.After(s.observedAt) {
		return fail()
	}
	next.observedAt = observed
	return next, nil
}
func backupStatusRank(status string) int {
	switch status {
	case "":
		return -1
	case "not-observed":
		return 0
	case "starting":
		return 1
	case "running":
		return 2
	case "dumpDone":
		return 3
	case "done":
		return 4
	case "error", "canceled":
		return 5
	}
	return -2
}
func backupTimestampBefore(a, b hostmongo.Timestamp) bool {
	return a.Seconds < b.Seconds || a.Seconds == b.Seconds && a.Increment < b.Increment
}
