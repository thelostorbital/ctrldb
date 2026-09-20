// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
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
	if s == nil || ctx == nil || s.inputs == nil || s.inputs.inputs == nil || s.authority == nil || s.authority.job == nil || s.authority.running == nil {
		return PBMHeartbeatReceipt{}, errEngineInstall
	}
	a := s.authority
	a.job.mu.Lock()
	defer a.job.mu.Unlock()
	if a.heartbeatAttempted || s.Revalidate(ctx) != nil {
		return PBMHeartbeatReceipt{}, errEngineInstall
	}
	a.heartbeatAttempted = true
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
	err := c.check(ctx, time.Now().UTC())
	if err == nil {
		a.heartbeatIntent, err = pbmWrite(c, "pbm.heartbeat.intent.json", intent)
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
		return got, readErr
	}
	first, second, err := advancingHeartbeat(ctx, observe, a.running.ProviderStartedAt, heartbeatWait)
	if err != nil || s.Revalidate(ctx) != nil {
		return PBMHeartbeatReceipt{}, errEngineInstall
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.check(ctx, time.Now().UTC()) != nil || a.verifyRecordsLocked() != nil || s.inputs.verifyLocked(ctx, time.Now().UTC(), true) != nil || time.Since(second.ObservedAt) < 0 || time.Since(second.ObservedAt) > 30*time.Second {
		return PBMHeartbeatReceipt{}, errEngineInstall
	}
	result := PBMHeartbeatReceipt{"HostPBMHeartbeatV1", c.Digest(), a.running.Creation.ContainerID, first, second, time.Now().UTC()}
	a.heartbeatEvidence, err = pbmWrite(c, "pbm.heartbeat.result.json", result)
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
