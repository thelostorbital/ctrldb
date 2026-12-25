// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// PITRVerificationInput binds the original completed backup and the host's
// subsequently observed bridge/window. These values are metadata, not authority.
type PITRVerificationInput struct {
	Completed hostmongo.BackupSnapshot `json:"completed"`
	Bridge    hostmongo.PITRBridge     `json:"bridge"`
	Window    hostmongo.PITRWindow     `json:"window"`
}

func (in PITRVerificationInput) SHA256() string {
	raw, err := json.Marshal(in)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func (s BackupObservationState) PITRVerificationInput() (PITRVerificationInput, bool) {
	if !s.complete || !s.bridge || !s.window || s.Failed() {
		return PITRVerificationInput{}, false
	}
	return PITRVerificationInput{s.completion, s.pitr, s.pitrWindow}, true
}

// PITRByteVerification records one independently downloaded generation. Size is
// the stored (s2-compressed) object; DecodedSize is its decoded length, which
// equals PBM's recorded chunk size. It does not certify the base archive, the
// entire window, DR, restoration or protection.
type PITRByteVerification struct {
	Schema                 string    `json:"schema"`
	InputSHA256            string    `json:"inputSHA256"`
	Bucket                 string    `json:"bucket"`
	BucketDescriptorSHA256 string    `json:"bucketDescriptorSHA256"`
	BucketSettingsSHA256   string    `json:"bucketSettingsSHA256"`
	Object                 string    `json:"object"`
	Generation             string    `json:"generation"`
	Metageneration         string    `json:"metageneration"`
	Size                   int64     `json:"size"`
	DecodedSize            int64     `json:"decodedSize"`
	CRC32C                 string    `json:"crc32c"`
	SHA256                 string    `json:"sha256"`
	ObservedAt             time.Time `json:"observedAt"`
	VerifiedAt             time.Time `json:"verifiedAt"`
	ValidUntil             time.Time `json:"validUntil"`
}

func (r PITRByteVerification) Matches(in PITRVerificationInput, now time.Time) bool {
	for _, value := range []string{r.Generation, r.Metageneration} {
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil || n <= 0 || strconv.FormatInt(n, 10) != value {
			return false
		}
	}
	crc, err := base64.StdEncoding.DecodeString(r.CRC32C)
	return r.Schema == "PITRByteVerificationV1" && hashPattern.MatchString(r.InputSHA256) && r.InputSHA256 == in.SHA256() && in.Bridge.Found && in.Window.Chunks > 0 && r.Size > 0 && r.DecodedSize == in.Bridge.Size && r.Bucket != "" && r.Object != "" && hashPattern.MatchString(r.BucketDescriptorSHA256) && hashPattern.MatchString(r.BucketSettingsSHA256) && hashPattern.MatchString(r.SHA256) && err == nil && len(crc) == 4 && base64.StdEncoding.EncodeToString(crc) == r.CRC32C && !now.IsZero() && now.Location() == time.UTC && r.ObservedAt.Location() == time.UTC && r.VerifiedAt.Location() == time.UTC && r.ValidUntil.Location() == time.UTC && !r.ObservedAt.Before(in.Window.ObservedAt) && !r.VerifiedAt.Before(r.ObservedAt) && !r.VerifiedAt.After(now) && now.Before(r.ValidUntil) && !r.ValidUntil.After(r.ObservedAt.Add(MaxPITRByteProofLifetime))
}

// PITRByteVerifier must perform a bounded read, honor cancellation, and return
// only sanitized evidence. It runs concurrently with ownership refreshes and
// must not use the controller stream or mutate cloud/host resources.
type PITRByteVerifier interface {
	VerifyPITRBytes(context.Context, PITRVerificationInput) (PITRByteVerification, error)
}

// PITRByteRecorder persists validated evidence under original live ownership.
// It runs on the protocol writer; it must not perform a long provider download.
type PITRByteRecorder interface {
	RecordPITRBytes(context.Context, PITRVerificationInput, PITRByteVerification) error
}

type pitrVerificationResult struct {
	input   PITRVerificationInput
	receipt PITRByteVerification
	err     error
}
type pitrVerificationWork struct {
	verifier PITRByteVerifier
	recorder PITRByteRecorder
	started  bool
	result   <-chan pitrVerificationResult
	joined   <-chan struct{}
}

func (w *pitrVerificationWork) start(ctx context.Context, state BackupObservationState) {
	if w == nil || w.started {
		return
	}
	input, ok := state.PITRVerificationInput()
	if !ok {
		return
	}
	w.started = true
	result := make(chan pitrVerificationResult, 1)
	joined := make(chan struct{})
	w.result, w.joined = result, joined
	go func() {
		defer close(joined)
		receipt, err := w.verifier.VerifyPITRBytes(ctx, input)
		result <- pitrVerificationResult{input, receipt, err}
	}()
}
func (w *pitrVerificationWork) results() <-chan pitrVerificationResult {
	if w == nil {
		return nil
	}
	return w.result
}
func (w *pitrVerificationWork) join() {
	if w != nil && w.joined != nil {
		<-w.joined
	}
}
func (c *controllerContinuity) recordPITRBytes(parent context.Context, w *pitrVerificationWork, result pitrVerificationResult, until time.Time) error {
	if w == nil || result.err != nil || !result.receipt.Matches(result.input, walltime.Now()) {
		return errControllerOwnership
	}
	expected, ok := c.backupState.PITRVerificationInput()
	if !ok || expected != result.input {
		return errControllerOwnership
	}
	if result.receipt.ValidUntil.Before(until) {
		until = result.receipt.ValidUntil
	}
	ctx, cancel := context.WithDeadline(parent, until)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = c.stream.Close() })
	defer stop()
	if ctx.Err() != nil || w.recorder.RecordPITRBytes(ctx, result.input, result.receipt) != nil || ctx.Err() != nil || !result.receipt.Matches(result.input, walltime.Now()) {
		return errControllerOwnership
	}
	if !stop() || ctx.Err() != nil {
		return errControllerOwnership
	}
	w.result = nil // One verification and one durable result; never redispatch.
	c.pitrRecorded = true
	return nil
}

// MaxPITRByteProofLifetime bounds a PITR byte verification's validity from
// its observation (owner decision 2026-12-06; was two minutes): a restart
// verifies the backup route and a fresh provider check after it, about six
// minutes at live provider speed, before the host stops services.
const MaxPITRByteProofLifetime = 10 * time.Minute
