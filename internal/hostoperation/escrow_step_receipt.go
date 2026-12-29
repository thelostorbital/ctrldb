// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

// EscrowStepReceipt contains public identities and hashes only. Complete means
// this one host step finished under its permit, not that provider readback,
// complete escrow, or recoverability has been independently verified.
type EscrowStepReceipt struct {
	Schema                string              `json:"schema"`
	ClaimSHA256           string              `json:"claimSHA256"`
	ConfigurationSHA256   string              `json:"configurationSHA256"`
	Step                  string              `json:"step"`
	PermitSHA256          string              `json:"permitSHA256"`
	PreviousReceiptSHA256 string              `json:"previousReceiptSHA256"`
	StartedAt             time.Time           `json:"startedAt"`
	CompletedAt           time.Time           `json:"completedAt"`
	Version               *EscrowVersionWrite `json:"version"`
	Complete              bool                `json:"complete"`
}

func escrowStepReceiptDigest(r EscrowStepReceipt) string {
	raw, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

// ValidateReceipt checks the original permit and exact target. A valid failure
// receipt is retained evidence only; no failure can advance the step chain.
// Provider readback remains separate even for a complete host receipt.
func (v *SignedEscrowStepProtection) ValidateReceipt(raw []byte, desired host.EscrowConfiguration, succeeded bool, now time.Time) (EscrowStepReceipt, error) {
	fail := func() (EscrowStepReceipt, error) { return EscrowStepReceipt{}, errEscrow }
	if v == nil || v.digest == "" || len(v.evidence) == 0 || now.IsZero() || now.Location() != time.UTC || len(raw) == 0 || len(raw) > 16<<10 || !v.matchesConfiguration(desired) {
		return fail()
	}
	var r EscrowStepReceipt
	if json.Unmarshal(raw, &r) != nil {
		return fail()
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(raw, canonical) {
		return fail()
	}
	// A refusal before native admission may have no receipt. This does not
	// assert that no cloud mutation occurred or permit the command to repeat.
	empty, _ := json.Marshal(EscrowStepReceipt{})
	if !succeeded && bytes.Equal(raw, empty) {
		return r, nil
	}
	p, protection := v.permit, v.permit.Protection
	if r.Schema != "HostEscrowStepWriteV1" || r.ClaimSHA256 != protection.ClaimSHA256 || r.ConfigurationSHA256 != protection.ConfigurationSHA256 || r.Step != p.Step || r.PermitSHA256 != v.digest || r.PreviousReceiptSHA256 != p.PreviousReceiptSHA256 || r.Complete != succeeded || !reportTime(r.StartedAt, protection.ObservedAt, protection.ValidUntil, now) {
		return fail()
	}
	if succeeded {
		if !reportTime(r.CompletedAt, r.StartedAt, protection.ValidUntil, now) {
			return fail()
		}
	} else if !r.CompletedAt.IsZero() {
		return fail()
	}
	if p.Step == "seal" {
		if r.Version != nil {
			return fail()
		}
		return r, nil
	}
	if r.Version == nil {
		if succeeded {
			return fail()
		}
		return r, nil
	}
	version := r.Version
	parent := strings.Split(p.Parent, "/")
	if len(parent) != 4 {
		return fail()
	}
	prefix := "projects/" + protection.ProjectNumber + "/secrets/" + parent[3] + "/versions/"
	suffix := strings.TrimPrefix(version.Version, prefix)
	number, err := strconv.ParseUint(suffix, 10, 64)
	if err != nil || number == 0 || strconv.FormatUint(number, 10) != suffix || !strings.HasPrefix(version.Version, prefix) || version.Key != p.Step || !hashPattern.MatchString(version.SHA256) || version.AddedAt.IsZero() || version.AddedAt.Location() != time.UTC || version.AddedAt.Before(r.StartedAt) || version.AddedAt.After(now) || len(version.Etag) < 3 || len(version.Etag) > 256 || version.Etag[0] != '"' || version.Etag[len(version.Etag)-1] != '"' || strings.ContainsAny(version.Etag, "\r\n\t") {
		return fail()
	}
	if succeeded && version.AddedAt.After(r.CompletedAt) {
		return fail()
	}
	// A provider acknowledgement received after permit expiry remains evidence
	// on failure. The complete flag and completion time above prevent it from
	// authorizing the next step; neither this check nor recording retries POST.
	return r, nil
}
