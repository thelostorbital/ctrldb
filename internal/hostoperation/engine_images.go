// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// PrepareImages pulls the two compiled release images under the original host
// claim. It preserves the engine-start fence: image availability alone neither
// authorizes jobs nor proves cleanup custody of image layers.
func (r *EngineObservation) PrepareImages(ctx context.Context) error {
	if r == nil || ctx == nil {
		return errEngineInstall
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.imagesAttempted || len(r.record) == 0 || r.revalidateLocked(ctx, true) != nil {
		return errEngineInstall
	}
	r.imagesAttempted = true
	c := r.installed.state.staged.inputs.claim
	ctx, cancel := context.WithDeadline(ctx, c.record.Request.ExpiresAt)
	defer cancel()
	// Never reinterpret a previous attempt as permission to retry.
	for _, name := range []string{"engine.images.result.json", "engine.image.mongo.intent.json", "engine.image.mongo.result.json", "engine.image.pbm.intent.json", "engine.image.pbm.result.json"} {
		if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
			return errEngineInstall
		}
	}
	receipts := make([]hostdocker.ImageReceipt, 0, 2)
	for _, reference := range []string{host.MongoImage, host.PBMImage} {
		if r.revalidateLocked(ctx, true) != nil {
			return errEngineInstall
		}
		authority := &engineImageAuthority{observation: r, reference: reference}
		receipt, err := r.client.PullImage(ctx, reference, authority)
		if err != nil || r.revalidateLocked(ctx, true) != nil {
			return errEngineInstall
		}
		receipts = append(receipts, receipt)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.installed.verifyStartedLocked(ctx, r.running) != nil {
		return errEngineInstall
	}
	result := struct {
		Schema       string                    `json:"schema"`
		ClaimSHA256  string                    `json:"claimSHA256"`
		EngineSHA256 string                    `json:"engineSHA256"`
		Images       []hostdocker.ImageReceipt `json:"images"`
		ReadyForJobs bool                      `json:"readyForJobs"`
	}{"HostEngineImagesResultV1", c.Digest(), r.installed.state.staged.files.SHA256(), receipts, false}
	if writeStageRecord(c.root, "engine.images.result.json", result) != nil {
		return errEngineInstall
	}
	data, err := json.Marshal(result)
	if err != nil {
		return errEngineInstall
	}
	identity, err := c.root.Lstat("engine.images.result.json")
	if err != nil || verifyEngineRecord(c.root, "engine.images.result.json", data, identity) != nil {
		return errEngineInstall
	}
	r.imageResult, r.imageIdentity = data, identity
	return nil
}

// Only used synchronously while EngineObservation.mu is held. This lock order
// prevents concurrent API revalidation from deadlocking the Client request gate.
type engineImageAuthority struct {
	observation         *EngineObservation
	reference, daemon   string
	attempted, recorded bool
	started             time.Time
}

func (a *engineImageAuthority) name() string {
	if a.reference == host.MongoImage {
		return "mongo"
	}
	return "pbm"
}
func (a *engineImageAuthority) BeforePull(ctx context.Context, reference, daemon string) error {
	if a == nil || a.observation == nil || a.attempted {
		return errEngineInstall
	}
	a.attempted = true
	if reference != a.reference || (reference != host.MongoImage && reference != host.PBMImage) || daemon == "" || a.observation.revalidateLocked(ctx, false) != nil {
		return errEngineInstall
	}
	r := a.observation
	c := r.installed.state.staged.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.installed.verifyStartedLocked(ctx, r.running) != nil {
		return errEngineInstall
	}
	a.started = walltime.Now()
	intent := struct {
		Schema       string    `json:"schema"`
		ClaimSHA256  string    `json:"claimSHA256"`
		EngineSHA256 string    `json:"engineSHA256"`
		DaemonID     string    `json:"daemonId"`
		Reference    string    `json:"reference"`
		StartedAt    time.Time `json:"startedAt"`
	}{"HostEngineImageIntentV1", c.Digest(), r.installed.state.staged.files.SHA256(), daemon, reference, a.started}
	if writeStageRecord(c.root, "engine.image."+a.name()+".intent.json", intent) != nil || r.installed.verifyStartedLocked(ctx, r.running) != nil {
		return errEngineInstall
	}
	a.daemon = daemon
	return nil
}
func (a *engineImageAuthority) RecordImage(ctx context.Context, receipt hostdocker.ImageReceipt) error {
	if a == nil || a.observation == nil || a.daemon == "" || a.recorded || receipt.Schema != "HostImageAvailabilityV1" || receipt.Reference != a.reference || receipt.DaemonID != a.daemon || receipt.ObservedAt.Location() != time.UTC || receipt.ObservedAt.Before(a.started) || receipt.ObservedAt.After(walltime.Now()) || !validImageDigest(receipt.ConfigDigest) || (a.reference == host.MongoImage && receipt.ConfigDigest != host.MongoImageConfigDigest) || (a.reference == host.PBMImage && receipt.ConfigDigest != host.PBMImageConfigDigest) {
		return errEngineInstall
	}
	c := a.observation.installed.state.staged.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	// Preserve observed results after expiry; this grants no subsequent mutation.
	if c.active != engineStartStep || c.checkOwnership(ctx) != nil {
		return errEngineInstall
	}
	result := struct {
		Schema      string                  `json:"schema"`
		ClaimSHA256 string                  `json:"claimSHA256"`
		Receipt     hostdocker.ImageReceipt `json:"receipt"`
	}{"HostEngineImageResultV1", c.Digest(), receipt}
	if writeStageRecord(c.root, "engine.image."+a.name()+".result.json", result) != nil {
		return errEngineInstall
	}
	a.recorded = true
	return nil
}
func validImageDigest(value string) bool {
	if !strings.HasPrefix(value, "sha256:") {
		return false
	}
	digest := strings.TrimPrefix(value, "sha256:")
	decoded, err := hex.DecodeString(digest)
	return err == nil && len(decoded) == 32 && hex.EncodeToString(decoded) == digest
}
