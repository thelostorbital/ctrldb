// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

// PBMBackupPermit is distinct from permission to configure PBM. The issuer
// must verify current original-resource custody, deletion/overwrite denial,
// backup protection, budget and exclusive operation ownership before signing.
// Hashes reference that evidence; they do not establish those facts themselves.
type PBMBackupPermit struct {
	Schema                string                      `json:"schema"`
	Request               PBMStorageProtectionRequest `json:"request"`
	StorageConfigID       string                      `json:"storageConfigId"`
	StorageDocumentSHA256 string                      `json:"storageDocumentSHA256"`
	StorageEpoch          hostmongo.Timestamp         `json:"storageEpoch"`
	ProtectionSHA256      string                      `json:"protectionSHA256"`
	BudgetSHA256          string                      `json:"budgetSHA256"`
	ObservedAt            time.Time                   `json:"observedAt"`
	ValidUntil            time.Time                   `json:"validUntil"`
}
type SignedPBMBackupProtection struct {
	permit    PBMBackupPermit
	keySHA256 string
	evidence  []byte
}

// PBMBackupPermitLifetime is the longest a backup permit may outlive its
// custody observation. The controller must still issue it within 20 seconds
// and dispatch it within 30 seconds of that observation; this bound covers
// the host's run, a full check followed by a dispatch of up to
// hostmongo.PBMBackupDispatchWindow, which rechecks the permit after the
// command. Live attempt 118 (11 Dec 2026) spent about
// 13 seconds on the custody reads, so a permit ending 30 seconds after the
// observation expired one second before the host's final check.
const PBMBackupPermitLifetime = 2 * time.Minute

func validBackupPermit(p PBMBackupPermit, now time.Time) bool {
	id, err := hex.DecodeString(p.StorageConfigID)
	storage := PBMStorageProtectionPermit{"HostPBMStorageProtectionV1", p.Request, p.ProtectionSHA256, p.ObservedAt, p.ValidUntil}
	return p.Schema == "HostPBMBackupProtectionV1" && validStoragePermit(storage, now) && !p.ValidUntil.After(p.ObservedAt.Add(PBMBackupPermitLifetime)) && hashPattern.MatchString(p.BudgetSHA256) && err == nil && len(id) == 12 && p.StorageConfigID != "000000000000000000000000" && hex.EncodeToString(id) == p.StorageConfigID && hashPattern.MatchString(p.StorageDocumentSHA256) && p.StorageEpoch.Seconds > 0
}
func VerifyPBMBackupPermit(trustedKey, document, signature []byte, now time.Time) (*SignedPBMBackupProtection, error) {
	if len(trustedKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize || len(document) == 0 || len(document) > 4096 || !ed25519.Verify(ed25519.PublicKey(trustedKey), document, signature) {
		return nil, errInitialization
	}
	var p PBMBackupPermit
	if json.Unmarshal(document, &p) != nil {
		return nil, errInitialization
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(document, canonical) || !validBackupPermit(p, now) {
		return nil, errInitialization
	}
	evidence, err := json.Marshal(struct {
		Schema    string `json:"schema"`
		PublicKey []byte `json:"publicKey"`
		Document  []byte `json:"document"`
		Signature []byte `json:"signature"`
	}{"HostPBMBackupProtectionEvidenceV1", trustedKey, document, signature})
	if err != nil {
		return nil, errInitialization
	}
	sum := sha256.Sum256(trustedKey)
	return &SignedPBMBackupProtection{p, hex.EncodeToString(sum[:]), evidence}, nil
}
