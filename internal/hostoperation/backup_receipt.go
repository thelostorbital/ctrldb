// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"time"
)

// ValidateBackupReceipt validates reported command identity and partial outcome.
// It does not establish agent execution, backup completion, or safe release.
func (v *SignedPBMBackupProtection) ValidateBackupReceipt(raw []byte, desired host.PBMStorageConfiguration, succeeded bool, now time.Time) error {
	if v == nil || len(v.evidence) == 0 || now.IsZero() || now.Location() != time.UTC || len(raw) == 0 || len(raw) > 16384 {
		return errInitialization
	}
	var r hostmongo.BackupDispatchReceipt
	if json.Unmarshal(raw, &r) != nil {
		return errInitialization
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, raw) {
		return errInitialization
	}
	if r == (hostmongo.BackupDispatchReceipt{}) && !succeeded {
		return nil
	}
	p := v.permit
	// The protocol timestamp is whole seconds; truncate only the lower bound.
	if desired.ManifestRevision() != p.Request.ManifestSHA256 || desired.SHA256() != p.Request.ConfigurationSHA256 || hostmongo.VerifyBackupCommandIntent(r.Intent, desired) != nil || r.Intent.Timestamp < p.ObservedAt.Unix() || !time.Unix(r.Intent.Timestamp, 0).Before(p.ValidUntil) || r.Intent.Timestamp > now.Unix() || r.Acknowledged && !r.Dispatched || r.ReadbackVerified && !r.Acknowledged || succeeded && (!r.Dispatched || !r.Acknowledged || !r.ReadbackVerified) {
		return errInitialization
	}
	return nil
}
