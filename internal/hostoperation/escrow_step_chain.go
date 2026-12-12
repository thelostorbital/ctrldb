// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

// EscrowStepChain tracks authenticated host results in their fixed order. It
// does not certify provider readback. Controllers must durably record each accepted result and require
// independent readback before authorizing the following step.
// Its zero value expects root; returned chains never alias earlier chains.
type EscrowStepChain struct {
	entries []escrowStepEntry
}

type escrowStepEntry struct {
	permit  SignedEscrowStepProtection
	receipt EscrowStepReceipt
}

func (c EscrowStepChain) NextStep() string {
	steps := EscrowSteps()
	if len(c.entries) >= len(steps) {
		return ""
	}
	return steps[len(c.entries)]
}

func (c EscrowStepChain) PreviousReceiptSHA256() string {
	if len(c.entries) == 0 {
		return ""
	}
	return escrowStepReceiptDigest(c.entries[len(c.entries)-1].receipt)
}

// ValidateNextPermit binds fresh dispatch authority to the original claim,
// configuration, expiry, signing key, project, and accepted predecessor.
func (c EscrowStepChain) ValidateNextPermit(v *SignedEscrowStepProtection, desired host.EscrowConfiguration, claim string, expires, now time.Time) error {
	if v == nil || v.digest == "" || len(v.evidence) == 0 || !hashPattern.MatchString(v.keySHA256) || !hashPattern.MatchString(claim) || expires.IsZero() || expires.Location() != time.UTC || !validEscrowStepPermit(v.permit, now) || !v.matchesConfiguration(desired) || c.NextStep() == "" || v.permit.Step != c.NextStep() || v.permit.PreviousReceiptSHA256 != c.PreviousReceiptSHA256() {
		return errEscrow
	}
	p := v.permit.Protection
	if p.ClaimSHA256 != claim || p.ValidUntil.After(expires) {
		return errEscrow
	}
	if len(c.entries) > 0 {
		first := c.entries[0].permit
		last := c.entries[len(c.entries)-1].receipt
		if v.keySHA256 != first.keySHA256 || p.ProjectNumber != first.permit.Protection.ProjectNumber || p.ClaimSHA256 != first.permit.Protection.ClaimSHA256 || p.ConfigurationSHA256 != first.permit.Protection.ConfigurationSHA256 || p.ManifestSHA256 != first.permit.Protection.ManifestSHA256 || p.ObservedAt.Before(last.CompletedAt) {
			return errEscrow
		}
	}
	return nil
}

// AcceptReceipt accepts only successful host evidence. Validation uses the
// permit's original observation time, allowing delayed recording of a result
// that completed within its own permit window. This does not renew that permit
// or authorize another dispatch. Every next dispatch needs fresh authority.
func (c EscrowStepChain) AcceptReceipt(v *SignedEscrowStepProtection, raw []byte, desired host.EscrowConfiguration, claim string, expires, now time.Time) (EscrowStepChain, error) {
	if v == nil || c.ValidateNextPermit(v, desired, claim, expires, v.permit.Protection.ObservedAt) != nil {
		return c, errEscrow
	}
	r, err := v.ValidateReceipt(raw, desired, true, now)
	if err != nil {
		return c, err
	}
	next := EscrowStepChain{entries: make([]escrowStepEntry, len(c.entries)+1)}
	copy(next.entries, c.entries)
	next.entries[len(c.entries)] = escrowStepEntry{permit: *v, receipt: r}
	return next, nil
}

// Complete means all four host writes and the seal were accepted. It is not
// evidence that the credentials are independently readable or recoverable.
func (c EscrowStepChain) Complete() bool { return len(c.entries) == len(EscrowSteps()) }

// Versions returns complete host claims only after seal. Partial claims must
// be read from the individual receipt and cannot masquerade as complete escrow.
func (c EscrowStepChain) Versions() []EscrowVersionWrite {
	if !c.Complete() {
		return nil
	}
	versions := make([]EscrowVersionWrite, 4)
	for i := range versions {
		versions[i] = *c.entries[i].receipt.Version
	}
	return versions
}
