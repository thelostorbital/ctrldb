// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

var errStoragePermit = errors.New("PBM storage protection permit rejected")

// PBMStorageProtectionPermit is signed only after the controller has verified
// the approved plan, continuous environment ownership, current bucket and IAM
// protections, and exact original host identity. Issuance is a separate gate;
// this structure cannot turn arbitrary observations into authorization.
type PBMStorageProtectionPermit struct {
	Schema           string                      `json:"schema"`
	Request          PBMStorageProtectionRequest `json:"request"`
	ProtectionSHA256 string                      `json:"protectionSHA256"`
	ObservedAt       time.Time                   `json:"observedAt"`
	ValidUntil       time.Time                   `json:"validUntil"`
}

// SignedPBMStorageProtection holds an immutable verified permit. The controller
// session key must be pinned independently through the original authenticated
// operation channel, never accepted from the permit itself or substituted with
// the release-signing key. It neither queries GCP nor establishes key trust.
type SignedPBMStorageProtection struct {
	permit              PBMStorageProtectionPermit
	controllerKeySHA256 string
	evidence            []byte
}

// VerifyPBMStoragePermit accepts only canonical signed bytes with an explicitly
// trusted controller session key. The five-minute maximum includes observation
// time, rather than starting a fresh lifetime when the host receives the permit.
func VerifyPBMStoragePermit(trustedSessionKey, document, signature []byte, now time.Time) (*SignedPBMStorageProtection, error) {
	if len(trustedSessionKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize || len(document) == 0 || len(document) > 4096 || !ed25519.Verify(ed25519.PublicKey(trustedSessionKey), document, signature) {
		return nil, errStoragePermit
	}
	var permit PBMStorageProtectionPermit
	if json.Unmarshal(document, &permit) != nil {
		return nil, errStoragePermit
	}
	canonical, err := json.Marshal(permit)
	if err != nil || !bytes.Equal(canonical, document) || !validStoragePermit(permit, now) {
		return nil, errStoragePermit
	}
	digest := sha256.Sum256(trustedSessionKey)
	evidence, err := json.Marshal(struct {
		Schema    string `json:"schema"`
		PublicKey []byte `json:"publicKey"`
		Document  []byte `json:"document"`
		Signature []byte `json:"signature"`
	}{"HostPBMStorageProtectionEvidenceV1", trustedSessionKey, document, signature})
	if err != nil {
		return nil, errStoragePermit
	}
	return &SignedPBMStorageProtection{permit: permit, controllerKeySHA256: hex.EncodeToString(digest[:]), evidence: evidence}, nil
}

func validStoragePermit(p PBMStorageProtectionPermit, now time.Time) bool {
	r := p.Request
	return p.Schema == "HostPBMStorageProtectionV1" && hashPattern.MatchString(p.ProtectionSHA256) && hashPattern.MatchString(r.ClaimSHA256) && hashPattern.MatchString(r.ContainerID) && hashPattern.MatchString(r.ManifestSHA256) && hashPattern.MatchString(r.ConfigurationSHA256) && projectPattern.MatchString(r.Project) && zonePattern.MatchString(r.Zone) && instancePattern.MatchString(r.InstanceID) && !now.IsZero() && !p.ObservedAt.IsZero() && p.ObservedAt.Location() == time.UTC && p.ValidUntil.Location() == time.UTC && r.ExpiresAt.Location() == time.UTC && !now.Before(p.ObservedAt) && now.Before(p.ValidUntil) && p.ValidUntil.After(p.ObservedAt) && !p.ValidUntil.After(p.ObservedAt.Add(5*time.Minute)) && !p.ValidUntil.After(r.ExpiresAt)
}

func (v *SignedPBMStorageProtection) VerifyPBMStorageProtection(ctx context.Context, request PBMStorageProtectionRequest) (string, error) {
	if v == nil || ctx == nil || ctx.Err() != nil || request != v.permit.Request || !validStoragePermit(v.permit, walltime.Now()) {
		return "", errStoragePermit
	}
	return v.permit.ProtectionSHA256, nil
}

func (v *SignedPBMStorageProtection) matchesControllerKey(digest string) bool {
	return v != nil && hashPattern.MatchString(digest) && v.controllerKeySHA256 == digest
}
