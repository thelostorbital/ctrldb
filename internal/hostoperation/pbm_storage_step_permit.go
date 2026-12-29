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
)

// PBMStorageSteps returns the fixed admission sequence. Each step requires new
// controller evidence; callers cannot change the sequence through this slice.
func PBMStorageSteps() []string {
	return []string{"admit", "intent", "insert", "readback", "verify", "record", "seal"}
}

// PBMStorageStepProtectionPermit binds one bounded storage step to its exact
// predecessor. It is deliberately not interchangeable with a one-shot permit.
type PBMStorageStepProtectionPermit struct {
	Schema                string                     `json:"schema"`
	Protection            PBMStorageProtectionPermit `json:"protection"`
	Step                  string                     `json:"step"`
	PreviousReceiptSHA256 string                     `json:"previousReceiptSHA256"`
}

// SignedPBMStorageStepProtection owns canonical evidence verified against an
// independently trusted controller key. Signature verification does not prove
// provider protections or authorize dispatch outside a validated step chain.
type SignedPBMStorageStepProtection struct {
	permit    PBMStorageStepProtectionPermit
	keySHA256 string
	digest    string
	evidence  []byte
}

func validStorageStepPermit(p PBMStorageStepProtectionPermit, now time.Time) bool {
	if p.Schema != "HostPBMStorageStepProtectionV1" || !validStoragePermit(p.Protection, now) {
		return false
	}
	for i, step := range PBMStorageSteps() {
		if p.Step == step {
			if i == 0 {
				return p.PreviousReceiptSHA256 == ""
			}
			return hashPattern.MatchString(p.PreviousReceiptSHA256)
		}
	}
	return false
}

// VerifyPBMStorageStepPermit rejects noncanonical bytes, unknown fields and
// expired evidence. It preserves the original observation-based lifetime.
func VerifyPBMStorageStepPermit(trustedSessionKey, document, signature []byte, now time.Time) (*SignedPBMStorageStepProtection, error) {
	if len(trustedSessionKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize || len(document) == 0 || len(document) > 4096 || !ed25519.Verify(ed25519.PublicKey(trustedSessionKey), document, signature) {
		return nil, errStoragePermit
	}
	var p PBMStorageStepProtectionPermit
	if json.Unmarshal(document, &p) != nil {
		return nil, errStoragePermit
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(canonical, document) || !validStorageStepPermit(p, now) {
		return nil, errStoragePermit
	}
	evidence, err := json.Marshal(struct {
		Schema    string `json:"schema"`
		PublicKey []byte `json:"publicKey"`
		Document  []byte `json:"document"`
		Signature []byte `json:"signature"`
	}{"HostPBMStorageStepProtectionEvidenceV1", trustedSessionKey, document, signature})
	if err != nil {
		return nil, errStoragePermit
	}
	keyHash, documentHash := sha256.Sum256(trustedSessionKey), sha256.Sum256(document)
	return &SignedPBMStorageStepProtection{permit: p, keySHA256: hex.EncodeToString(keyHash[:]), digest: hex.EncodeToString(documentHash[:]), evidence: evidence}, nil
}

// Permit returns a value copy; modifying it cannot renew verified authority.
func (v *SignedPBMStorageStepProtection) Permit() PBMStorageStepProtectionPermit {
	if v == nil {
		return PBMStorageStepProtectionPermit{}
	}
	return v.permit
}
