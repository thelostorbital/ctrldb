// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// PBMHeartbeatReceipt proves two advancing observations under this continuous
// original process/claim. It does not certify configured or usable backups.
type PBMHeartbeatReceipt struct {
	Schema      string             `json:"schema"`
	ClaimSHA256 string             `json:"claimSHA256"`
	ContainerID string             `json:"containerId"`
	First       hostmongo.Snapshot `json:"first"`
	Second      hostmongo.Snapshot `json:"second"`
	VerifiedAt  time.Time          `json:"verifiedAt"`
}

// VerifyHeartbeat records one readiness attempt, with no claim release or
// service restart on failure. Only an empty registry or unchanged heartbeat
// permits another bounded read; malformed state, drift or lost authority stop.
func (s *StartedPBM) VerifyHeartbeat(ctx context.Context) (PBMHeartbeatReceipt, error) {
	return s.verifyHeartbeat(ctx, nil)
}

// reportHeartbeat takes fresh observations after initialization revalidation.
// Its separate single-use journal preserves the original readiness evidence.
func (s *StartedPBM) reportHeartbeat(ctx context.Context, original PBMHeartbeatReceipt) (PBMHeartbeatReceipt, error) {
	return s.verifyHeartbeat(ctx, &original)
}

func (s *StartedPBM) verifyHeartbeat(ctx context.Context, original *PBMHeartbeatReceipt) (PBMHeartbeatReceipt, error) {
	if s == nil || ctx == nil || s.inputs == nil || s.inputs.inputs == nil || s.inputs.inputs.claim == nil || s.authority == nil || s.authority.job == nil || s.authority.running == nil {
		return PBMHeartbeatReceipt{}, errEngineInstall
	}
	a := s.authority
	a.job.mu.Lock()
	defer a.job.mu.Unlock()
	attempted := &a.heartbeatAttempted
	intentEvidence, resultEvidence := &a.heartbeatIntent, &a.heartbeatEvidence
	prefix := "pbm.heartbeat"
	if original != nil {
		attempted = &a.heartbeatReportAttempted
		intentEvidence, resultEvidence = &a.heartbeatReportIntent, &a.heartbeatReportEvidence
		prefix += ".report"
		encoded, err := json.Marshal(original)
		if err != nil || !bytes.Equal(encoded, a.heartbeatEvidence.data) || original.Schema != "HostPBMHeartbeatV1" || original.ClaimSHA256 != s.inputs.inputs.claim.Digest() || original.ContainerID != a.running.Creation.ContainerID {
			return PBMHeartbeatReceipt{}, errEngineInstall
		}
	}
	if *attempted || s.Revalidate(ctx) != nil {
		return PBMHeartbeatReceipt{}, errEngineInstall
	}
	*attempted = true
	c := s.inputs.inputs.claim
	ctx, cancel := context.WithDeadline(ctx, c.record.Request.ExpiresAt)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, 90*time.Second)
	defer stop()
	c.mu.Lock()
	intent := struct {
		Schema      string `json:"schema"`
		ClaimSHA256 string `json:"claimSHA256"`
		ContainerID string `json:"containerId"`
	}{"HostPBMHeartbeatIntentV1", c.Digest(), a.running.Creation.ContainerID}
	err := c.check(ctx, walltime.Now())
	if err == nil {
		*intentEvidence, err = pbmWrite(c, prefix+".intent.json", intent)
	}
	c.mu.Unlock()
	if err != nil {
		return PBMHeartbeatReceipt{}, errEngineInstall
	}
	observe := func(ctx context.Context) (hostmongo.Snapshot, error) {
		if s.Revalidate(ctx) != nil {
			return hostmongo.Snapshot{}, errEngineInstall
		}
		c.mu.Lock()
		ca, readErr := readPBMCA(c.root)
		digest := sha256.Sum256(ca)
		if readErr == nil && hex.EncodeToString(digest[:]) != c.record.Request.CASHA256 {
			readErr = errPBMInputs
		}
		c.mu.Unlock()
		defer clear(ca)
		if readErr != nil {
			return hostmongo.Snapshot{}, errEngineInstall
		}
		got, readErr := hostmongo.ObservePBM(ctx, hostmongo.Identity{ReplicaSet: c.record.Request.ReplicaSet, MemberDNS: c.record.Request.MemberDNS}, ca, s.inputs.password)
		if s.Revalidate(ctx) != nil {
			return hostmongo.Snapshot{}, errEngineInstall
		}
		if original != nil && (readErr != nil || !heartbeatContinues(*original, got)) {
			return hostmongo.Snapshot{}, errEngineInstall
		}
		return got, readErr
	}
	first, second, err := advancingHeartbeat(ctx, observe, a.running.ProviderStartedAt, heartbeatWait)
	if err != nil || s.Revalidate(ctx) != nil {
		return PBMHeartbeatReceipt{}, errEngineInstall
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.check(ctx, walltime.Now()) != nil || a.verifyRecordsLocked() != nil || s.inputs.verifyLocked(ctx, walltime.Now(), true) != nil || time.Since(second.ObservedAt) < 0 || time.Since(second.ObservedAt) > 30*time.Second {
		return PBMHeartbeatReceipt{}, errEngineInstall
	}
	result := PBMHeartbeatReceipt{"HostPBMHeartbeatV1", c.Digest(), a.running.Creation.ContainerID, first, second, walltime.Now()}
	*resultEvidence, err = pbmWrite(c, prefix+".result.json", result)
	if err != nil {
		return PBMHeartbeatReceipt{}, errEngineInstall
	}
	return result, nil
}

func advancingHeartbeat(ctx context.Context, observe func(context.Context) (hostmongo.Snapshot, error), started time.Time, wait func(context.Context) error) (hostmongo.Snapshot, hostmongo.Snapshot, error) {
	var first hostmongo.Snapshot
	for ctx.Err() == nil {
		current, err := observe(ctx)
		if errors.Is(err, hostmongo.ErrPending) && first.RegistryID == "" {
			if wait(ctx) == nil {
				continue
			}
			break
		}
		if err != nil {
			break
		}
		if first.RegistryID == "" {
			first = current
		} else {
			advanced, err := hostmongo.Progress(first, current, started)
			if err != nil {
				break
			}
			if advanced {
				return first, current, nil
			}
		}
		if wait(ctx) != nil {
			break
		}
	}
	return hostmongo.Snapshot{}, hostmongo.Snapshot{}, errEngineInstall
}

func heartbeatWait(ctx context.Context) error {
	timer := time.NewTimer(6 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return errEngineInstall
	case <-timer.C:
		return nil
	}
}

// A fresh report must retain the registry observed during initialization. The
// surrounding native checks bind the original process; elapsed time alone does
// not authorize accepting a replacement registry or regressed database clock.
func heartbeatContinues(original PBMHeartbeatReceipt, first hostmongo.Snapshot) bool {
	previous := original.Second
	after := func(a, b hostmongo.Timestamp) bool {
		return a.Seconds > b.Seconds || a.Seconds == b.Seconds && a.Increment > b.Increment
	}
	return !original.VerifiedAt.IsZero() && first.ObservedAt.After(original.VerifiedAt) && first.RegistryID == previous.RegistryID && first.ReplicaSet == previous.ReplicaSet && first.Node == previous.Node && first.PBMVersion == previous.PBMVersion && first.MongoVersion == previous.MongoVersion && !after(previous.Heartbeat, first.Heartbeat) && !after(previous.ClusterTime, first.ClusterTime)
}
