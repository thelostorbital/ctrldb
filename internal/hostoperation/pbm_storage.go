// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

// ObserveStorage reads the reviewed manifest's exact PBM configuration under
// the original process, operation, and credential custody. This is read-only;
// a matching configuration does not prove this operation wrote it, and must
// never substitute for a creation receipt or storage-protection proof.
func (s *StartedPBM) ObserveStorage(ctx context.Context, desired host.PBMStorageConfiguration) (hostmongo.PBMStorageSnapshot, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || s.inputs == nil || s.inputs.inputs == nil || s.inputs.inputs.claim == nil || s.authority == nil || s.authority.job == nil || s.authority.running == nil {
		return hostmongo.PBMStorageSnapshot{}, errEngineInstall
	}
	a := s.authority
	a.job.mu.Lock()
	defer a.job.mu.Unlock()
	c := s.inputs.inputs.claim
	// Refuse a foreign manifest before any Docker or database observation.
	if desired.ManifestRevision() != c.record.Request.ManifestSHA256 || desired.SHA256() == "" || len(a.heartbeatEvidence.data) == 0 {
		return hostmongo.PBMStorageSnapshot{}, errEngineInstall
	}
	ctx, cancel := context.WithDeadline(ctx, c.record.Request.ExpiresAt)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	check := func() error {
		started := time.Now()
		err := s.Revalidate(ctx)
		phaseSince(ctx, "observe-pbm-revalidate", started)
		if err != nil {
			return errEngineInstall
		}
		defer phaseSince(ctx, "observe-pbm-current", time.Now())
		return a.withCurrent(ctx, func(c *Claim) error { return a.verifyRecordsLocked() })
	}
	if check() != nil {
		return hostmongo.PBMStorageSnapshot{}, errEngineInstall
	}
	c.mu.Lock()
	ca, err := readPBMCA(c.root)
	sum := sha256.Sum256(ca)
	if err == nil && hex.EncodeToString(sum[:]) != c.record.Request.CASHA256 {
		err = errPBMInputs
	}
	c.mu.Unlock()
	defer clear(ca)
	if err != nil {
		return hostmongo.PBMStorageSnapshot{}, errEngineInstall
	}
	started := time.Now()
	observed, err := hostmongo.ObservePBMStorage(ctx, hostmongo.Identity{ReplicaSet: c.record.Request.ReplicaSet, MemberDNS: c.record.Request.MemberDNS}, ca, s.inputs.password, desired)
	phaseSince(ctx, "observe-read", started)
	if err != nil || check() != nil || ctx.Err() != nil {
		return hostmongo.PBMStorageSnapshot{}, errEngineInstall
	}
	return observed, nil
}
