// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

// PBMStorageProtectionRequest binds controller protection verification to this
// original host, operation and exact desired configuration. It contains no
// credentials or mutable collections.
type PBMStorageProtectionRequest struct {
	ClaimSHA256         string    `json:"claimSHA256"`
	ContainerID         string    `json:"containerId"`
	Project             string    `json:"project"`
	Zone                string    `json:"zone"`
	InstanceID          string    `json:"instanceId"`
	ManifestSHA256      string    `json:"manifestSHA256"`
	ConfigurationSHA256 string    `json:"configurationSHA256"`
	ExpiresAt           time.Time `json:"expiresAt"`
}

type PBMStorageReceipt struct {
	// FailureStage is diagnostic only and never proves that no mutation occurred.
	FailureStage     string                          `json:"failureStage,omitempty"`
	Schema           string                          `json:"schema"`
	ClaimSHA256      string                          `json:"claimSHA256"`
	ContainerID      string                          `json:"containerId"`
	ProtectionSHA256 string                          `json:"protectionSHA256"`
	Intent           hostmongo.PBMStorageWriteIntent `json:"intent"`
	Observed         hostmongo.PBMStorageSnapshot    `json:"observed"`
}

// ConfigureStorage consumes one admission under the original continuous claim.
// Failure never releases the claim or permits another attempt. The caller must
// supply a signed permit from the controller key pinned in the original claim.
// This method does not provision buckets
// or infer protection from a matching manifest.
func (s *StartedPBM) ConfigureStorage(ctx context.Context, desired host.PBMStorageConfiguration, protection *SignedPBMStorageProtection) (receipt PBMStorageReceipt, resultErr error) {
	stage := "storage-input"
	defer func() {
		if resultErr != nil && receipt.FailureStage == "" {
			receipt.FailureStage = stage
		}
	}()
	if s == nil || s.inputs == nil || s.inputs.inputs == nil || s.inputs.inputs.claim == nil || s.authority == nil || s.authority.job == nil || s.authority.running == nil {
		return PBMStorageReceipt{}, errEngineInstall
	}
	a := s.authority
	a.job.mu.Lock()
	defer a.job.mu.Unlock()
	if a.storageSteps != nil {
		a.storageSteps.stopped = true
		_ = a.storageSteps.database.Close()
		return PBMStorageReceipt{}, errEngineInstall
	}
	if ctx == nil || ctx.Err() != nil || protection == nil {
		return PBMStorageReceipt{}, errEngineInstall
	}
	c := s.inputs.inputs.claim
	stage = "storage-controller-key"
	if !protection.matchesControllerKey(c.record.Request.PBMControllerKeySHA256) {
		return PBMStorageReceipt{}, errEngineInstall
	}
	stage = "storage-admission"
	if a.storageAttempted || desired.ManifestRevision() != c.record.Request.ManifestSHA256 || desired.SHA256() == "" || len(a.heartbeatEvidence.data) == 0 {
		return PBMStorageReceipt{}, errEngineInstall
	}
	a.storageAttempted = true
	ctx, cancel := context.WithDeadline(ctx, c.record.Request.ExpiresAt)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, 40*time.Second)
	defer stop()
	j := &pbmStorageAuthority{service: s, desired: desired, protection: protection}
	if j.check(ctx) != nil {
		stage = j.failureStage
		return PBMStorageReceipt{}, errEngineInstall
	}
	stage = "storage-journal"
	if a.withCurrent(ctx, func(c *Claim) error {
		if a.verifyRecordsLocked() != nil || len(j.protection.evidence) == 0 {
			return errEngineInstall
		}
		var err error
		a.storageProtection, err = pbmWrite(c, "pbm.storage.protection.json", json.RawMessage(j.protection.evidence))
		if err != nil {
			return err
		}
		permitHash := sha256.Sum256(j.protection.evidence)
		a.storageAdmission, err = pbmWrite(c, "pbm.storage.admission.json", struct {
			Schema              string `json:"schema"`
			ClaimSHA256         string `json:"claimSHA256"`
			ContainerID         string `json:"containerId"`
			ConfigurationSHA256 string `json:"configurationSHA256"`
			ProtectionSHA256    string `json:"protectionSHA256"`
			PermitSHA256        string `json:"permitSHA256"`
		}{"HostPBMStorageAdmissionV1", c.Digest(), a.running.Creation.ContainerID, desired.SHA256(), j.protectionDigest, hex.EncodeToString(permitHash[:])})
		return err
	}) != nil {
		return PBMStorageReceipt{}, errEngineInstall
	}
	stage = "storage-ca"
	c.mu.Lock()
	ca, err := readPBMCA(c.root)
	sum := sha256.Sum256(ca)
	if err == nil && hex.EncodeToString(sum[:]) != c.record.Request.CASHA256 {
		err = errPBMInputs
	}
	c.mu.Unlock()
	defer clear(ca)
	if err != nil {
		return PBMStorageReceipt{}, errEngineInstall
	}
	observed, err := hostmongo.CreatePBMStorage(ctx, hostmongo.Identity{ReplicaSet: c.record.Request.ReplicaSet, MemberDNS: c.record.Request.MemberDNS}, ca, s.inputs.password, desired, j)
	return j.finish(ctx, observed, err)
}

// A recorded receipt remains investigation evidence if a later check fails.
// Returning it with an error never converts uncertain completion into success,
// reauthorizes an insert, or releases the original claim.
func (j *pbmStorageAuthority) finish(ctx context.Context, observed hostmongo.PBMStorageSnapshot, executionErr error) (PBMStorageReceipt, error) {
	if executionErr != nil || observed != j.receipt.Observed || j.receipt.Schema == "" || j.check(ctx) != nil {
		receipt := j.receipt
		receipt.FailureStage = "storage-completion"
		if executionErr != nil {
			receipt.FailureStage = hostmongo.PBMStorageFailureStage(executionErr)
		}
		if j.failureStage != "" {
			receipt.FailureStage = j.failureStage
		}
		return receipt, errEngineInstall
	}
	return j.receipt, nil
}

type pbmStorageAuthority struct {
	failureStage     string
	service          *StartedPBM
	desired          host.PBMStorageConfiguration
	protection       *SignedPBMStorageProtection
	protectionDigest string
	intent           hostmongo.PBMStorageWriteIntent
	receipt          PBMStorageReceipt
}

func (j *pbmStorageAuthority) check(ctx context.Context) error {
	j.failureStage = "storage-runtime"
	s := j.service
	if ctx.Err() != nil {
		j.failureStage = "storage-runtime-cancelled"
		if ctx.Err() == context.DeadlineExceeded {
			j.failureStage = "storage-runtime-deadline"
		}
		return errEngineInstall
	}
	if stage, err := s.revalidateWithStage(ctx); err != nil {
		j.failureStage = "storage-runtime-" + stage
		return errEngineInstall
	}
	a := s.authority
	c := s.inputs.inputs.claim
	j.failureStage = "storage-records"
	if stage, err := a.withCurrentStage(ctx, func(*Claim) error { return a.verifyRecordsLocked() }); err != nil {
		j.failureStage = "storage-records-" + stage
		return errEngineInstall
	}
	j.failureStage = "storage-permit"
	r := c.record.Request
	if !j.protection.matchesControllerKey(r.PBMControllerKeySHA256) {
		return errEngineInstall
	}
	request := PBMStorageProtectionRequest{c.Digest(), a.running.Creation.ContainerID, r.Project, r.Zone, r.InstanceID, r.ManifestSHA256, j.desired.SHA256(), r.ExpiresAt}
	digest, err := j.protection.VerifyPBMStorageProtection(ctx, request)
	if err != nil || !hashPattern.MatchString(digest) || (j.protectionDigest != "" && digest != j.protectionDigest) || ctx.Err() != nil {
		return errEngineInstall
	}
	j.failureStage = "storage-runtime-after-permit"
	if stage, err := s.revalidateWithStage(ctx); err != nil {
		j.failureStage = "storage-runtime-after-permit-" + stage
		return errEngineInstall
	}
	j.failureStage = ""
	j.protectionDigest = digest
	return nil
}

func (j *pbmStorageAuthority) BeforePBMStorageInsert(ctx context.Context, intent hostmongo.PBMStorageWriteIntent) error {
	if j.intent.ConfigID != "" || !validStorageIntent(intent, j.desired) || j.check(ctx) != nil {
		return errEngineInstall
	}
	a := j.service.authority
	if len(a.storageAdmission.data) == 0 || len(a.storageProtection.data) == 0 {
		return errEngineInstall
	}
	j.intent = intent
	return a.withCurrent(ctx, func(c *Claim) error {
		if a.verifyRecordsLocked() != nil {
			return errEngineInstall
		}
		var err error
		a.storageIntent, err = pbmWrite(c, "pbm.storage.intent.json", struct {
			Schema      string                          `json:"schema"`
			ClaimSHA256 string                          `json:"claimSHA256"`
			Intent      hostmongo.PBMStorageWriteIntent `json:"intent"`
		}{"HostPBMStorageIntentV1", c.Digest(), intent})
		return err
	})
}

func (j *pbmStorageAuthority) RevalidatePBMStorageInsert(ctx context.Context, intent hostmongo.PBMStorageWriteIntent) error {
	if intent != j.intent || j.intent.ConfigID == "" || len(j.service.authority.storageIntent.data) == 0 {
		return errEngineInstall
	}
	return j.check(ctx)
}

func (j *pbmStorageAuthority) RecordPBMStorageInsert(ctx context.Context, intent hostmongo.PBMStorageWriteIntent, observed hostmongo.PBMStorageSnapshot) error {
	if j.receipt.Schema != "" || j.RevalidatePBMStorageInsert(ctx, intent) != nil || observed.ConfigID != intent.ConfigID || observed.DocumentSHA256 != intent.DocumentSHA256 || observed.ConfigurationSHA256 != intent.ConfigurationSHA256 || observed.ManifestSHA256 != intent.ManifestSHA256 || observed.Epoch != intent.Epoch || !pbmObserved(observed.ObservedAt, j.service.authority.running.ProviderStartedAt) {
		return errEngineInstall
	}
	a := j.service.authority
	return a.withCurrent(ctx, func(c *Claim) error {
		if a.verifyRecordsLocked() != nil {
			return errEngineInstall
		}
		receipt := PBMStorageReceipt{Schema: "HostPBMStorageV1", ClaimSHA256: c.Digest(), ContainerID: a.running.Creation.ContainerID, ProtectionSHA256: j.protectionDigest, Intent: intent, Observed: observed}
		var err error
		a.storageEvidence, err = pbmWrite(c, "pbm.storage.result.json", receipt)
		if err == nil {
			j.receipt = receipt
		}
		return err
	})
}

func validStorageIntent(intent hostmongo.PBMStorageWriteIntent, desired host.PBMStorageConfiguration) bool {
	id, err := hex.DecodeString(intent.ConfigID)
	return err == nil && len(id) == 12 && intent.ConfigID != "000000000000000000000000" && hex.EncodeToString(id) == intent.ConfigID && hashPattern.MatchString(intent.DocumentSHA256) && intent.ConfigurationSHA256 != "" && intent.ConfigurationSHA256 == desired.SHA256() && intent.ManifestSHA256 == desired.ManifestRevision() && intent.Epoch.Seconds > 0
}

func validStorageFailureStage(stage string) bool {
	for _, phase := range []string{"state", "engine", "script", "inputs", "evidence", "callback"} {
		for _, ending := range []string{"", "-deadline", "-cancelled"} {
			if stage == "storage-records-"+phase+ending {
				return true
			}
		}
	}
	for _, prefix := range []string{"storage-runtime-", "storage-runtime-after-permit-"} {
		for _, phase := range []string{"inputs", "inspection", "process", "records"} {
			for _, ending := range []string{"", "-deadline", "-cancelled"} {
				if stage == prefix+phase+ending {
					return true
				}
			}
		}
	}
	switch stage {
	case "storage-runtime-deadline", "storage-runtime-cancelled":
		return true
	case "host-input", "host-recovery", "storage-input", "storage-controller-key", "storage-admission", "storage-journal", "storage-ca", "storage-completion", "storage-runtime", "storage-records", "storage-permit", "storage-runtime-after-permit":
		return true
	}
	return hostmongo.ValidPBMStorageFailureStage(stage)
}
