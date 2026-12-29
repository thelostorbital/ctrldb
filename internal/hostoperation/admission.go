// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"slices"
	"time"
)

var errAdmission = errors.New("host controller admission missing, invalid or expired")

// InitializationAdmission is a controller attestation of the exact reviewed
// request and current ownership evidence. The issuer must verify approval and
// continuous environment ownership; a signature alone cannot establish either.
// The independent session key must arrive through the authenticated enrollment
// channel, never from this document or an untrusted staged payload.
type InitializationAdmission struct {
	Schema          string    `json:"schema"`
	Request         Request   `json:"request"`
	OwnershipSHA256 string    `json:"ownershipSHA256"`
	ObservedAt      time.Time `json:"observedAt"`
	ValidUntil      time.Time `json:"validUntil"`
}

type VerifiedAdmission struct {
	admission                InitializationAdmission
	key, document, signature []byte
}

// VerifyAdmission accepts only the canonical signed initialization request.
// Admission lasts at most thirty seconds and cannot outlive the request. This
// is the initial admission gate, not a replacement for subsequent lock checks.
func VerifyAdmission(trustedSessionKey, document, signature []byte, now time.Time) (*VerifiedAdmission, error) {
	if len(trustedSessionKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize || len(document) == 0 || len(document) > 16<<10 || !ed25519.Verify(ed25519.PublicKey(trustedSessionKey), document, signature) {
		return nil, errAdmission
	}
	var a InitializationAdmission
	if json.Unmarshal(document, &a) != nil {
		return nil, errAdmission
	}
	canonical, err := json.Marshal(a)
	if err != nil || !bytes.Equal(canonical, document) || !validAdmission(a, now) {
		return nil, errAdmission
	}
	return &VerifiedAdmission{a, bytes.Clone(trustedSessionKey), bytes.Clone(document), bytes.Clone(signature)}, nil
}

func validAdmission(a InitializationAdmission, now time.Time) bool {
	return a.Schema == "HostInitializationAdmissionV1" && validRequest(a.Request, now) && slices.Equal(a.Request.Scripts, []string{"mdb-rs-init", "mdb-root-init", "mdb-pbm-init"}) && hashPattern.MatchString(a.OwnershipSHA256) && !a.ObservedAt.IsZero() && a.ObservedAt.Location() == time.UTC && a.ValidUntil.Location() == time.UTC && !now.Before(a.ObservedAt) && now.Before(a.ValidUntil) && a.ValidUntil.After(a.ObservedAt) && !a.ValidUntil.After(a.ObservedAt.Add(MaxOwnershipProofValidity)) && !a.ValidUntil.After(a.Request.ExpiresAt)
}

func (v *VerifiedAdmission) matches(request Request, now time.Time) bool {
	if v == nil {
		return false
	}
	checked, err := VerifyAdmission(v.key, v.document, v.signature, now)
	if err != nil {
		return false
	}
	a, err := json.Marshal(request)
	if err != nil {
		return false
	}
	b, err := json.Marshal(checked.admission.Request)
	original, originalErr := json.Marshal(v.admission)
	return err == nil && originalErr == nil && bytes.Equal(a, b) && bytes.Equal(original, v.document)
}

func (v *VerifiedAdmission) evidenceJSON() []byte {
	data, _ := json.Marshal(struct {
		Schema    string `json:"schema"`
		PublicKey []byte `json:"publicKey"`
		Document  []byte `json:"document"`
		Signature []byte `json:"signature"`
	}{"HostInitializationAdmissionEvidenceV1", v.key, v.document, v.signature})
	return data
}

// AcquireAdmitted is the signed controller entrypoint. The release key is
// separate from the controller session key. The durable claim includes the
// signed admission so replacing its ownership/request evidence breaks custody.
// Caller must retain the continuous environment lock throughout execution.
func AcquireAdmitted(ctx context.Context, root *os.Root, admission *VerifiedAdmission, trustedReleaseKey []byte, now time.Time) (*Claim, error) {
	if admission == nil || !admission.matches(admission.admission.Request, now) || ctx == nil || ctx.Err() != nil {
		return nil, errAdmission
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return nil, errors.New("host acquisition requires root on Linux AMD64")
	}
	if _, err := CheckMongoKernel(ctx); err != nil {
		return nil, err
	}
	client := metadataClient()
	defer client.CloseIdleConnections()
	claim, err := acquireOnHostAdmitted(ctx, root, admission.admission.Request, trustedReleaseKey, now, client, admission)
	if err != nil {
		return nil, err
	}
	claim.nativeKernelChecked = true
	return claim, nil
}
