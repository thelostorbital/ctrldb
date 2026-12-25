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

	"github.com/thelostorbital/ctrldb/internal/host"
)

// EscrowStepProtectionPermit authorizes one previously undispatched credential
// step, or the final verification. Fresh source evidence and the original
// approval are still required by the controller before signing each permit.
// A new permit cannot retry a consumed step or resume a lost host claim.
type EscrowStepProtectionPermit struct {
	Schema                string                 `json:"schema"`
	Protection            EscrowProtectionPermit `json:"protection"`
	Step                  string                 `json:"step"`
	Parent                string                 `json:"parent"`
	PreviousReceiptSHA256 string                 `json:"previousReceiptSHA256"`
}

type SignedEscrowStepProtection struct {
	permit    EscrowStepProtectionPermit
	keySHA256 string
	digest    string
	evidence  []byte
}

// EscrowSteps returns the fixed order. The seal is a separate fresh permit so
// final verification does not inherit the first credential's expired authority.
func EscrowSteps() []string { return []string{"root", "pbm", "keyfile", "cakey", "seal"} }

func escrowStepIndex(step string) int {
	for i, candidate := range EscrowSteps() {
		if step == candidate {
			return i
		}
	}
	return -1
}

func validEscrowStepPermit(p EscrowStepProtectionPermit, now time.Time) bool {
	index := escrowStepIndex(p.Step)
	if p.Schema != "HostEscrowStepProtectionV1" || !validEscrowPermit(p.Protection, now) || index < 0 {
		return false
	}
	if index == 0 && p.PreviousReceiptSHA256 != "" || index > 0 && !hashPattern.MatchString(p.PreviousReceiptSHA256) {
		return false
	}
	if p.Step == "seal" {
		return p.Parent == ""
	}
	return validEscrowParent(p.Parent, p.Protection.ProjectNumber)
}

// VerifyEscrowStepPermit accepts only the canonical, purpose-specific signed
// document. The returned value owns its evidence and cannot alias caller bytes.
func VerifyEscrowStepPermit(key, document, signature []byte, now time.Time) (*SignedEscrowStepProtection, error) {
	if len(key) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize || len(document) == 0 || len(document) > 4096 || !ed25519.Verify(ed25519.PublicKey(key), document, signature) {
		return nil, errEscrow
	}
	var p EscrowStepProtectionPermit
	if json.Unmarshal(document, &p) != nil {
		return nil, errEscrow
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(canonical, document) || !validEscrowStepPermit(p, now) {
		return nil, errEscrow
	}
	evidence, err := json.Marshal(struct {
		Schema    string `json:"schema"`
		PublicKey []byte `json:"publicKey"`
		Document  []byte `json:"document"`
		Signature []byte `json:"signature"`
	}{"HostEscrowStepProtectionEvidenceV1", key, document, signature})
	if err != nil {
		return nil, errEscrow
	}
	keyHash, digest := sha256.Sum256(key), sha256.Sum256(document)
	return &SignedEscrowStepProtection{p, hex.EncodeToString(keyHash[:]), hex.EncodeToString(digest[:]), evidence}, nil
}

func (v *SignedEscrowStepProtection) Permit() EscrowStepProtectionPermit {
	if v == nil {
		return EscrowStepProtectionPermit{}
	}
	return v.permit
}

func (v *SignedEscrowStepProtection) matches(c *Claim, desired host.EscrowConfiguration, next int, previous string, now time.Time) bool {
	if v == nil || !validEscrowStepPermit(v.permit, now) || escrowStepIndex(v.permit.Step) != next || v.permit.PreviousReceiptSHA256 != previous || !v.matchesConfiguration(desired) {
		return false
	}
	base := SignedEscrowProtection{permit: v.permit.Protection, keySHA256: v.keySHA256}
	return base.matches(c, desired, now)
}

func (v *SignedEscrowStepProtection) matchesConfiguration(desired host.EscrowConfiguration) bool {
	if v == nil || desired.SHA256() == "" || v.permit.Protection.ManifestSHA256 != desired.ManifestRevision() || v.permit.Protection.ConfigurationSHA256 != desired.SHA256() {
		return false
	}
	secrets, index := desired.Secrets(), escrowStepIndex(v.permit.Step)
	if len(secrets) != 4 || index < 0 {
		return false
	}
	if index == 4 {
		return v.permit.Parent == ""
	}
	return secrets[index].Key == v.permit.Step && secrets[index].Name == v.permit.Parent
}
