// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// EscrowWriteReceipt contains only provider identities and host-reported hashes.
// A partial receipt may accompany an error. Preserve it for investigation; it
// must never be interpreted as permission to retry or as verified recovery.
type EscrowWriteReceipt struct {
	Schema              string               `json:"schema"`
	ClaimSHA256         string               `json:"claimSHA256"`
	ConfigurationSHA256 string               `json:"configurationSHA256"`
	ProtectionSHA256    string               `json:"protectionSHA256"`
	StartedAt           time.Time            `json:"startedAt"`
	Versions            []EscrowVersionWrite `json:"versions"`
	Complete            bool                 `json:"complete"`
	ControllerVerified  bool                 `json:"controllerVerified"`
}

// Escrow adds exactly four initial versions from retained root-only recovery
// files, using this host's metadata identity. The separately pinned controller
// key must authorize exact sinks after exposure approval and protection proofs.
// An uncertain outcome permanently consumes this attempt; no resume, refresh,
// automatic version disable/destroy or claim release is implemented here.
func (s *InitializedHost) Escrow(ctx context.Context, desired host.EscrowConfiguration, permit *SignedEscrowProtection) (EscrowWriteReceipt, error) {
	if s == nil || ctx == nil || ctx.Err() != nil {
		return EscrowWriteReceipt{}, errEscrow
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.escrowAttempted || s.claim == nil || !s.claim.nativeKernelChecked || s.recovery == nil || s.pbm == nil || permit == nil {
		return EscrowWriteReceipt{}, errEscrow
	}
	ctx, cancel := context.WithDeadline(ctx, permit.permit.ValidUntil)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, 3*time.Minute)
	defer stop()
	a := escrowAuthority{state: s, desired: desired, permit: permit}
	if a.check(ctx) != nil {
		return EscrowWriteReceipt{}, errEscrow
	}
	s.escrowAttempted = true
	receipt := EscrowWriteReceipt{Schema: "HostEscrowWriteV1", ClaimSHA256: s.claim.Digest(), ConfigurationSHA256: desired.SHA256(), ProtectionSHA256: permit.permit.ProtectionSHA256, StartedAt: walltime.Now(), Versions: []EscrowVersionWrite{}}
	if a.recordIntent(ctx, "host.escrow.protection.json", json.RawMessage(permit.evidence)) != nil || a.recordIntent(ctx, "host.escrow.intent.json", receipt) != nil {
		return receipt, errEscrow
	}
	client := escrowAPIClient()
	defer client.CloseIdleConnections()
	for _, target := range desired.Secrets() {
		version, err := a.addOne(ctx, client, target)
		if version.Version != "" {
			receipt.Versions = append(receipt.Versions, version)
		}
		if err != nil {
			return receipt, errEscrow
		}
	}
	if len(receipt.Versions) != 4 || a.check(ctx) != nil {
		return receipt, errEscrow
	}
	receipt.Complete = true
	if a.recordIntent(ctx, "host.escrow.result.json", receipt) != nil {
		receipt.Complete = false
		return receipt, errEscrow
	}
	s.escrowComplete = true
	return receipt, nil
}

type escrowAuthority struct {
	state   *InitializedHost
	desired host.EscrowConfiguration
	permit  *SignedEscrowProtection
	records []jobEvidence
}

func (a *escrowAuthority) check(ctx context.Context) error {
	if !a.current(ctx) || a.state.pbm == nil || a.state.recovery == nil || a.state.pbm.Revalidate(ctx) != nil || a.state.recovery.Verify(ctx, walltime.Now()) != nil {
		return errEscrow
	}
	return a.checkLocal(ctx)
}

func (a *escrowAuthority) current(ctx context.Context) bool {
	return a != nil && a.state != nil && a.state.claim != nil && ctx != nil && ctx.Err() == nil && a.permit.matches(a.state.claim, a.desired, walltime.Now())
}

// Local custody permits intent recording, not cloud dispatch or a successful
// escrow result. The full check remains mandatory immediately before every
// secret write and before marking the complete operation successful.
func (a *escrowAuthority) checkLocal(ctx context.Context) error {
	if !a.current(ctx) {
		return errEscrow
	}
	c := a.state.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	return a.checkLocalLocked(ctx)
}

func (a *escrowAuthority) checkLocalLocked(ctx context.Context) error {
	if !a.current(ctx) || a.state.claim.check(ctx, walltime.Now()) != nil || !a.current(ctx) {
		return errEscrow
	}
	if a.verifyRecordsLocked() != nil || !a.current(ctx) {
		return errEscrow
	}
	return nil
}
func (a *escrowAuthority) verifyRecordsLocked() error {
	for _, record := range a.records {
		if verifyEngineRecord(a.state.claim.root, record.name, record.data, record.identity) != nil {
			return errEscrow
		}
	}
	return nil
}
func (a *escrowAuthority) recordIntent(ctx context.Context, name string, value any) error {
	if !a.current(ctx) {
		return errEscrow
	}
	c := a.state.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if a.checkLocalLocked(ctx) != nil {
		return errEscrow
	}
	return a.writeRecordLocked(name, value)
}
func (a *escrowAuthority) writeRecordLocked(name string, value any) error {
	data, identity, err := writeMongoServiceRecord(a.state.claim.root, name, value)
	if err != nil {
		return errEscrow
	}
	a.records = append(a.records, jobEvidence{name, data, identity})
	return nil
}

// Recording an already received provider acknowledgement is not another cloud
// mutation. Preserve it after cancellation/expiry while original local custody
// remains valid; fail closed before any subsequent dispatch.
func (a *escrowAuthority) recordAcknowledgement(name string, value any) error {
	c := a.state.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if len(a.records) < 3 || c.checkOwnership(ctx) != nil || a.verifyRecordsLocked() != nil {
		return errEscrow
	}
	return a.writeRecordLocked(name, value)
}

func (a *escrowAuthority) recoveryValue(ctx context.Context, name string) ([]byte, error) {
	c := a.state.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if a.state.recovery.verifyLocked(ctx, walltime.Now()) != nil || a.verifyRecordsLocked() != nil {
		return nil, errEscrow
	}
	for _, file := range a.state.recovery.files {
		if file.name != name {
			continue
		}
		if file.size < 1 || file.size > 16<<10 {
			return nil, errEscrow
		}
		data := make([]byte, int(file.size))
		n, err := file.file.ReadAt(data, 0)
		if (err != nil && err != io.EOF) || n != len(data) || sha256.Sum256(data) != file.digest {
			clear(data)
			return nil, errEscrow
		}
		return data, nil
	}
	return nil, errEscrow
}

func (a *escrowAuthority) addOne(ctx context.Context, client *http.Client, target host.EscrowSecret) (EscrowVersionWrite, error) {
	if a.checkLocal(ctx) != nil || a.state.recovery == nil {
		return EscrowVersionWrite{}, errEscrow
	}
	value, err := a.recoveryValue(ctx, target.HostFile)
	if err != nil {
		return EscrowVersionWrite{}, errEscrow
	}
	defer clear(value)
	token, err := readEscrowToken(ctx, a.state.claim.metadata, a.desired.WriterServiceAccount(), a.permit.permit.ProjectNumber)
	if err != nil {
		return EscrowVersionWrite{}, errEscrow
	}
	sum := sha256.Sum256(value)
	digest := hex.EncodeToString(sum[:])
	at := walltime.Now()
	intent := struct {
		Schema      string    `json:"schema"`
		ClaimSHA256 string    `json:"claimSHA256"`
		Parent      string    `json:"parent"`
		SHA256      string    `json:"sha256"`
		StartedAt   time.Time `json:"startedAt"`
	}{"HostEscrowVersionIntentV1", a.state.claim.Digest(), target.Name, digest, at}
	if a.recordIntent(ctx, "host.escrow."+target.Key+".intent.json", intent) != nil || a.check(ctx) != nil {
		return EscrowVersionWrite{}, errEscrow
	}
	version, err := addEscrowVersion(ctx, client, target.Name, a.permit.permit.ProjectNumber, a.desired.ReplicationRegions(), token, value, at)
	if err != nil {
		return EscrowVersionWrite{}, errEscrow
	}
	version.Key, version.SHA256 = target.Key, digest
	if a.recordAcknowledgement("host.escrow."+target.Key+".result.json", version) != nil || a.checkLocal(ctx) != nil {
		return version, errEscrow
	}
	return version, nil
}
