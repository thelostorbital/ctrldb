// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

// restoreKinds is the only command order of a restore-rehearsal target: its
// copied storage, then a base restore, then a point-in-time restore.
var restoreKinds = []string{"storage", "restore-base", "restore-pitr"}

// recoveryKinds is the only command order of a deployment that replaces a lost
// environment: a deployment's own steps, with the copied backup catalogued and
// restored and its accounts taken over before any user of this deployment
// exists. One restore is enough: it replays the copied oplog in the same run.
var recoveryKinds = []string{"escrow", "storage", "recover-catalog", "recover-data", "recover-accounts", "access", "backup"}

// RecoveryKinds returns the fixed recovery order shared with the controller.
func RecoveryKinds() []string { return append([]string(nil), recoveryKinds...) }

// restoreRecordKeys names each restore command's host records.
var restoreRecordKeys = map[string]string{"restore-base": "base", "restore-pitr": "pitr", "recover-catalog": "catalog", "recover-data": "data", "recover-accounts": "accounts"}

// RestoreKinds returns the fixed restore-rehearsal order shared with the controller.
func RestoreKinds() []string { return append([]string(nil), restoreKinds...) }

var (
	restoreBackupName   = regexp.MustCompile(`^ctrldb-[0-9a-f]{24}$`)
	restoreSourceMember = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?:27017$`)
)

// RestoreRehearsalPermit authorizes one restore on an isolated target. The
// issuer verifies the restore operation's ownership, the copied storage and
// its separation from the source before signing. OplogSeconds is zero for a
// base restore and the point-in-time second for PITR. A recovery's catalogue,
// data and account permits all carry its one reviewed recovery second: zero
// when only the backup itself can be restored.
type RestoreRehearsalPermit struct {
	Schema       string                      `json:"schema"`
	Kind         string                      `json:"kind"`
	Request      PBMStorageProtectionRequest `json:"request"`
	BackupName   string                      `json:"backupName"`
	SourceMember string                      `json:"sourceMember"`
	OplogSeconds uint32                      `json:"oplogSeconds,omitempty"`
	ObservedAt   time.Time                   `json:"observedAt"`
	ValidUntil   time.Time                   `json:"validUntil"`
}

type SignedRestoreRehearsal struct {
	permit    RestoreRehearsalPermit
	keySHA256 string
	evidence  []byte
}

func (s *SignedRestoreRehearsal) Permit() RestoreRehearsalPermit {
	if s == nil {
		return RestoreRehearsalPermit{}
	}
	return s.permit
}

// RestorePermitLifetime bounds a restore permit. A base restore first resyncs
// the target's catalogue from the copied storage and waits for the copied
// backup and oplog window before it dispatches the restore under the same
// permit; live attempt 147 showed that cannot fit in 30 seconds. It gets the
// five minutes a storage step has. A point-in-time restore dispatches at once.
// Controller ownership is still renewed and checked throughout either.
func RestorePermitLifetime(kind string) time.Duration {
	// A recovery's catalogue step is the same resync and wait. Its account step
	// repeats the full custody check before each account change and at each of
	// the four points of turning PITR back on.
	switch kind {
	case "restore-base", "recover-catalog", "recover-accounts":
		return 5 * time.Minute
	}
	return 30 * time.Second
}

func validRestorePermit(p RestoreRehearsalPermit, now time.Time) bool {
	storage := PBMStorageProtectionPermit{"HostPBMStorageProtectionV1", p.Request, strings.Repeat("0", 64), p.ObservedAt, p.ValidUntil}
	past := int64(p.OplogSeconds) < p.ObservedAt.Unix()
	kind := (p.Kind == "restore-base" && p.OplogSeconds == 0) || (p.Kind == "restore-pitr" && p.OplogSeconds > 0 && past) ||
		(strings.HasPrefix(p.Kind, "recover-") && restoreRecordKeys[p.Kind] != "" && past)
	return p.Schema == "HostRestoreRehearsalPermitV1" && kind && validStoragePermit(storage, now) && !p.ValidUntil.After(p.ObservedAt.Add(RestorePermitLifetime(p.Kind))) &&
		restoreBackupName.MatchString(p.BackupName) && restoreSourceMember.MatchString(p.SourceMember)
}

// VerifyRestoreRehearsalPermit checks the enrolled controller's signature and
// the exact canonical permit.
func VerifyRestoreRehearsalPermit(trustedKey, document, signature []byte, now time.Time) (*SignedRestoreRehearsal, error) {
	if len(trustedKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize || len(document) == 0 || len(document) > 4096 || !ed25519.Verify(ed25519.PublicKey(trustedKey), document, signature) {
		return nil, errInitialization
	}
	var p RestoreRehearsalPermit
	if json.Unmarshal(document, &p) != nil {
		return nil, errInitialization
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(document, canonical) || !validRestorePermit(p, now) {
		return nil, errInitialization
	}
	evidence, err := json.Marshal(struct {
		Schema    string `json:"schema"`
		PublicKey []byte `json:"publicKey"`
		Document  []byte `json:"document"`
		Signature []byte `json:"signature"`
	}{"HostRestoreRehearsalEvidenceV1", trustedKey, document, signature})
	if err != nil {
		return nil, errInitialization
	}
	sum := sha256.Sum256(trustedKey)
	return &SignedRestoreRehearsal{p, hex.EncodeToString(sum[:]), evidence}, nil
}

// ValidateRestoreReceipt checks a target's reported restore against this
// permit. A success must carry the exact dispatched commands, PBM's terminal
// done status and restored canaries consistent with the recovery point; a
// failure may be partial but never claims verification.
func (s *SignedRestoreRehearsal) ValidateRestoreReceipt(raw []byte, succeeded bool) error {
	var r RestoreRehearsalReceipt
	if s == nil || s.permit.Kind == "recover-accounts" || len(raw) == 0 || len(raw) > 64<<10 || json.Unmarshal(raw, &r) != nil {
		return errInitialization
	}
	canonical, err := json.Marshal(r)
	p := s.permit
	if err != nil || !bytes.Equal(canonical, raw) || r.Schema != "HostRestoreRehearsalV1" || r.ClaimSHA256 != p.Request.ClaimSHA256 || r.Kind != p.Kind {
		return errInitialization
	}
	if !succeeded {
		if r.Verified {
			return errInitialization
		}
		return nil
	}
	if p.Kind == "recover-catalog" {
		return validRecoveryCatalog(r, p)
	}
	i := r.Restore.Intent
	if !r.Verified || !verifyRestoredCanaries(r, p) || r.Progress.Status != "done" || r.Progress.Failed || r.Progress.Reason != "" || !r.Progress.Found || !r.Progress.Terminal || r.Progress.Name != i.Name || r.Progress.CommandID != i.CommandID || r.Progress.Backup != p.BackupName || r.Progress.PITR != int64(p.OplogSeconds) ||
		!r.Restore.Dispatched || !r.Restore.Acknowledged || !r.Restore.ReadbackVerified || i.Kind != "restore" || hostmongo.VerifyRestoreCommandIntent(i) != nil || i.BackupName != p.BackupName || i.OplogSeconds != p.OplogSeconds ||
		r.Backup.Name != p.BackupName || !validRestoreReceiptTimes(r, p) {
		return errInitialization
	}
	switch p.Kind {
	case "restore-base":
		if r.Resync == nil || r.Window == nil || r.Window.Backup != r.Backup || r.Resync.Intent.Kind != "resync" || hostmongo.VerifyRestoreCommandIntent(r.Resync.Intent) != nil || !r.Resync.Dispatched || !r.Resync.Acknowledged || !r.Resync.ReadbackVerified || r.Resync.Intent.Timestamp < p.ObservedAt.Unix() || r.Resync.Intent.Timestamp > r.DispatchedAt.Unix() {
			return errInitialization
		}
	case "recover-data":
		if r.Resync != nil || (r.Window == nil) != (p.OplogSeconds == 0) || (r.Window != nil && !recoveryWindowReaches(*r.Window, r.Backup, p.OplogSeconds)) {
			return errInitialization
		}
	case "restore-pitr":
		if r.Resync != nil || r.Window == nil || int64(r.Window.End.Seconds) < int64(p.OplogSeconds) || int64(r.Backup.LastWrite.Seconds) >= int64(p.OplogSeconds) || r.Window.Backup != r.Backup {
			return errInitialization
		}
	}
	return nil
}

// A receipt may finish after the short dispatch permit expires, but must
// start within that permit and finish within the enrolled session. Observer
// timestamps are from the target's clock and must follow the command and
// each other; a stored success cannot splice in an earlier observation.
func validRestoreReceiptTimes(r RestoreRehearsalReceipt, p RestoreRehearsalPermit) bool {
	for _, at := range []time.Time{r.DispatchedAt, r.CompletedAt, r.Progress.ObservedAt, r.Canaries.ObservedAt, r.Canaries.NewestAt} {
		if at.IsZero() || at.Location() != time.UTC {
			return false
		}
	}
	return !r.DispatchedAt.Before(p.ObservedAt) && r.DispatchedAt.Before(p.ValidUntil) &&
		!r.CompletedAt.Before(r.DispatchedAt) && r.CompletedAt.Before(p.Request.ExpiresAt) &&
		r.Restore.Intent.Timestamp >= r.DispatchedAt.Unix() && r.Restore.Intent.Timestamp <= r.Progress.ObservedAt.Unix() &&
		!r.Progress.ObservedAt.Before(r.DispatchedAt) && !r.Progress.ObservedAt.After(r.Canaries.ObservedAt) && !r.Canaries.ObservedAt.After(r.CompletedAt) &&
		r.Canaries.Newest == r.Canaries.NewestAt.Format(time.RFC3339) &&
		r.RecoverySecs == int64(r.CompletedAt.Sub(r.DispatchedAt).Seconds())
}
