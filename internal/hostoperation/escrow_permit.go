// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

var errEscrow = errors.New("host escrow incomplete or refused; preserve original claim and investigate")

// EscrowProtectionPermit may be issued only after exposure approval, current
// sink/IAM/audit protections, original host identity and continuous environment
// ownership are verified. Its lifetime must also be capped by those sources.
// This type does not implement or replace the controller issuance boundary.
type EscrowProtectionPermit struct {
	Schema              string    `json:"schema"`
	ClaimSHA256         string    `json:"claimSHA256"`
	ManifestSHA256      string    `json:"manifestSHA256"`
	ConfigurationSHA256 string    `json:"configurationSHA256"`
	ProtectionSHA256    string    `json:"protectionSHA256"`
	ProjectNumber       string    `json:"projectNumber"`
	ObservedAt          time.Time `json:"observedAt"`
	ValidUntil          time.Time `json:"validUntil"`
}

type SignedEscrowProtection struct {
	permit    EscrowProtectionPermit
	keySHA256 string
	evidence  []byte
}

// VerifyEscrowPermit requires an independently trusted controller session key.
// The original host claim must pin that same key before any secret is sent.
func VerifyEscrowPermit(trustedKey, document, signature []byte, now time.Time) (*SignedEscrowProtection, error) {
	if len(trustedKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize || len(document) == 0 || len(document) > 4096 || !ed25519.Verify(ed25519.PublicKey(trustedKey), document, signature) {
		return nil, errEscrow
	}
	var p EscrowProtectionPermit
	if json.Unmarshal(document, &p) != nil {
		return nil, errEscrow
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(canonical, document) || !validEscrowPermit(p, now) {
		return nil, errEscrow
	}
	evidence, err := json.Marshal(struct {
		Schema    string `json:"schema"`
		PublicKey []byte `json:"publicKey"`
		Document  []byte `json:"document"`
		Signature []byte `json:"signature"`
	}{"HostEscrowProtectionEvidenceV1", trustedKey, document, signature})
	if err != nil {
		return nil, errEscrow
	}
	sum := sha256.Sum256(trustedKey)
	return &SignedEscrowProtection{p, hex.EncodeToString(sum[:]), evidence}, nil
}

func validEscrowPermit(p EscrowProtectionPermit, now time.Time) bool {
	number, err := strconv.ParseUint(p.ProjectNumber, 10, 64)
	return err == nil && number > 0 && strconv.FormatUint(number, 10) == p.ProjectNumber && p.Schema == "HostEscrowProtectionV1" && hashPattern.MatchString(p.ClaimSHA256) && hashPattern.MatchString(p.ManifestSHA256) && hashPattern.MatchString(p.ConfigurationSHA256) && hashPattern.MatchString(p.ProtectionSHA256) && !now.IsZero() && !p.ObservedAt.IsZero() && p.ObservedAt.Location() == time.UTC && p.ValidUntil.Location() == time.UTC && !now.Before(p.ObservedAt) && now.Before(p.ValidUntil) && p.ValidUntil.After(p.ObservedAt) && !p.ValidUntil.After(p.ObservedAt.Add(5*time.Minute))
}

func (v *SignedEscrowProtection) matches(c *Claim, desired host.EscrowConfiguration, now time.Time) bool {
	return v != nil && c != nil && hashPattern.MatchString(c.record.Request.EscrowControllerKeySHA256) && v.keySHA256 == c.record.Request.EscrowControllerKeySHA256 && validEscrowPermit(v.permit, now) && v.permit.ClaimSHA256 == c.Digest() && v.permit.ManifestSHA256 == c.record.Request.ManifestSHA256 && desired.ManifestRevision() == c.record.Request.ManifestSHA256 && desired.Project() == c.record.Request.Project && desired.SHA256() != "" && v.permit.ConfigurationSHA256 == desired.SHA256() && !v.permit.ValidUntil.After(c.record.Request.ExpiresAt)
}
