// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

var errControllerOwnership = errors.New("controller ownership unavailable or interrupted; preserve claim and investigate")

// MaxOwnershipProofValidity bounds one controller ownership proof from the
// verified lock heartbeat it reports. Renewing and re-reading the control
// storage lock takes tens of seconds against the live provider, so a lost
// lock or revoked permission is noticed within this bound.
const MaxOwnershipProofValidity = 2 * time.Minute

// ControllerOwnershipProof is issued only after the controller revalidates the
// same uninterrupted environment ownership and original approval. Hashes bind
// its evidence; the host cannot itself verify a cloud lock from these hashes.
// Each refresh is claim-specific, sequential, and valid for at most
// MaxOwnershipProofValidity.
type ControllerOwnershipProof struct {
	Schema                   string    `json:"schema"`
	ClaimSHA256              string    `json:"claimSHA256"`
	AdmissionOwnershipSHA256 string    `json:"admissionOwnershipSHA256"`
	OwnershipSHA256          string    `json:"ownershipSHA256"`
	Sequence                 uint64    `json:"sequence"`
	ObservedAt               time.Time `json:"observedAt"`
	ValidUntil               time.Time `json:"validUntil"`
}

type controllerOwnership struct {
	key               []byte
	origin            string
	sequence          uint64
	continuousFrom    time.Time
	observedAt, until time.Time
	recordName        string
	record            []byte
	identity          os.FileInfo
	lost              bool
}

// Called under Claim.mu, including acquisition before publishing the handle.
// Once a gap is observed it is terminal: a later signature cannot resume it.
func (c *Claim) controllerAllows(now time.Time) bool {
	s := c.controller
	if s == nil || s.lost {
		return false
	}
	if s.sequence > 0 && verifyEngineRecord(c.root, s.recordName, s.record, s.identity) != nil {
		s.lost = true
		return false
	}
	current := walltime.Now()
	// Callers may sample now before waiting for Claim.mu while a refresh
	// advances observedAt. That timestamp must belong to the original continuous
	// window; the actual clock must still satisfy the latest signed proof.
	if now.IsZero() || s.continuousFrom.IsZero() || now.Before(s.continuousFrom) || !now.Before(s.until) || current.Before(s.observedAt) || !current.Before(s.until) {
		s.lost = true
		return false
	}
	return true
}

func (c *Claim) parseOwnershipProof(document, signature []byte, now time.Time) (ControllerOwnershipProof, error) {
	var p ControllerOwnershipProof
	s := c.controller
	if s == nil || len(s.key) != ed25519.PublicKeySize || len(document) == 0 || len(document) > 4096 || len(signature) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(s.key), document, signature) || json.Unmarshal(document, &p) != nil {
		return ControllerOwnershipProof{}, errControllerOwnership
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(canonical, document) || p.Schema != "HostControllerOwnershipV1" || p.ClaimSHA256 != c.Digest() || p.AdmissionOwnershipSHA256 != s.origin || !hashPattern.MatchString(p.OwnershipSHA256) || p.Sequence == 0 || p.Sequence != s.sequence+1 || p.ObservedAt.Location() != time.UTC || p.ValidUntil.Location() != time.UTC || p.ObservedAt.Before(s.observedAt) || now.Before(p.ObservedAt) || !now.Before(p.ValidUntil) || !p.ValidUntil.After(p.ObservedAt) || p.ValidUntil.After(p.ObservedAt.Add(MaxOwnershipProofValidity)) || p.ValidUntil.After(c.record.Request.ExpiresAt) {
		return ControllerOwnershipProof{}, errControllerOwnership
	}
	return p, nil
}

// RefreshControllerOwnership records a fresh signature from the ORIGINAL
// session key before extending the host dispatch window. It never releases a
// claim, changes approval scope, resumes a gap, or retries an ambiguous write.
// Already-dispatched acknowledgements still use checkOwnership and remain
// recordable after this window closes; a receipt cannot authorize another step.
func (c *Claim) RefreshControllerOwnership(ctx context.Context, document, signature []byte, now time.Time) error {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return errControllerOwnership
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.record.Admission) == 0 || !c.controllerAllows(now) || c.checkOwnership(ctx) != nil {
		return errControllerOwnership
	}
	p, err := c.parseOwnershipProof(document, signature, now)
	if err != nil {
		return err
	}
	if c.check(ctx, walltime.Now()) != nil {
		c.controller.lost = true
		return errControllerOwnership
	}
	// Do not record a proof that expired while revalidating the host identity.
	if _, err := c.parseOwnershipProof(document, signature, walltime.Now()); err != nil {
		return err
	}
	evidence := struct {
		Schema    string `json:"schema"`
		Document  []byte `json:"document"`
		Signature []byte `json:"signature"`
	}{"HostControllerOwnershipEvidenceV1", bytes.Clone(document), bytes.Clone(signature)}
	name := fmt.Sprintf("controller.ownership.%020d.json", p.Sequence)
	encoded, err := json.Marshal(evidence)
	if err != nil {
		return errControllerOwnership
	}
	if writeStageRecord(c.root, name, evidence) != nil {
		c.controller.lost = true
		return errControllerOwnership
	}
	if ctx.Err() != nil {
		c.controller.lost = true
		return errControllerOwnership
	}
	// The old window must still be continuous after the durable write.
	if !c.controllerAllows(walltime.Now()) {
		return errControllerOwnership
	}
	identity, err := c.root.Lstat(name)
	if err != nil || verifyEngineRecord(c.root, name, encoded, identity) != nil {
		c.controller.lost = true
		return errControllerOwnership
	}
	c.controller.recordName, c.controller.record, c.controller.identity = name, encoded, identity
	c.controller.sequence = p.Sequence
	c.controller.observedAt, c.controller.until = p.ObservedAt, p.ValidUntil
	if !c.controllerAllows(walltime.Now()) {
		return errControllerOwnership
	}
	return nil
}
