// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// accessCustodyCheck is a short recheck of the original access secrets:
// creation metadata, the exact direct policy recorded at creation, and either
// no versions (before the host writes) or exactly the reported versions.
type accessCustodyCheck struct {
	digest     string
	observedAt time.Time
}

// accessPermitLifetime is how long the host may work under one access
// permit: the host verifier's maximum. The permit must still be issued within
// 20 seconds and dispatched within 30 seconds of the custody check; this
// bound only covers the host's run, which GrantAccess itself caps at four
// minutes. Live attempt 111 needed about 20 seconds just to write the CA and
// one application secret, so the former 30-second permit expired before the
// first user was created.
const accessPermitLifetime = 5 * time.Minute

// accessPermitMinimumRun is the least time an access permit must leave the
// host when issued. Live attempt 115 (10 Dec 2026) took 9-11 s per custody
// check and about 3 minutes for the whole run, but the permit was issued
// with 2 minutes 53 seconds left of an admission window that renews only at
// its midpoint. Issuing waits for a renewed window instead.
const accessPermitMinimumRun = 3*time.Minute + 30*time.Second

// backupPermitMinimumRun is the least time a backup permit must leave the
// host when issued: the host's full check before dispatch (about 9 seconds
// on live attempt 120) plus the whole dispatch window, which includes the
// checks around the PBM command.
const backupPermitMinimumRun = 90 * time.Second

// permitCoversRun reports whether a permit valid until valid leaves the host
// run from now. window is the renewable admission window (evidence lifetime
// bounded by the lock lease); a window too short to ever cover the full run
// requires three quarters of it, so a renewed window still issues.
func permitCoversRun(valid, now time.Time, window, run time.Duration) bool {
	return !valid.Before(now.Add(min(run, window*3/4)))
}

func accessPermitValidUntil(observedAt, until, expires time.Time) time.Time {
	valid := observedAt.Add(accessPermitLifetime)
	for _, limit := range []time.Time{until, expires} {
		if limit.Before(valid) {
			valid = limit
		}
	}
	return valid
}

type secretVersionRow struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

// observeAccess reads every original access secret. Before the access permit
// no version may exist; afterwards each secret must hold exactly the one
// enabled version the host reported, so no foreign payload can be used.
func (s *deploymentHostSession) observeAccess(ctx context.Context, receipt *hostoperation.AccessReceipt) (accessCustodyCheck, error) {
	p := s.access.p
	c := p.owner.store.read
	p.mu.Lock()
	defer p.mu.Unlock()
	// Dated once the provider mutex is held (still before the first read):
	// waiting for an admission refresh must not use up the 20-second window.
	started := c.clock().UTC()
	if p.escrow == nil {
		return accessCustodyCheck{}, stagedStep("access", 1, errDeploymentHostSession)
	}
	sinks := p.escrow.AccessSinks()
	if len(sinks) == 0 || len(sinks) != len(p.escrow.access.Profiles())+1 {
		return accessCustodyCheck{}, stagedStep("access", 2, errDeploymentHostSession)
	}
	expected := map[string]string{}
	if receipt != nil {
		if len(receipt.Profiles) != len(sinks)-1 || !receipt.Complete {
			return accessCustodyCheck{}, stagedStep("access", 3, errDeploymentHostSession)
		}
		expected["access-ca"] = receipt.CA.Version
		for _, r := range receipt.Profiles {
			expected["access-"+r.Profile] = r.Secret.Version
		}
	}
	common := commandContext{account: s.access.inputs.Account, project: s.access.inputs.Project, projectNumber: p.owner.storage.gate.guard.ProjectNumber, zone: s.access.inputs.Zone}
	var parts []json.RawMessage
	for _, sink := range sinks {
		metadata, err := p.readOriginalEscrowSecret(ctx, common, sink.Key)
		if err != nil {
			return accessCustodyCheck{}, stagedStep("access", 4, err)
		}
		id := strings.TrimPrefix(sink.Name, "projects/"+common.project+"/secrets/")
		raw, err := c.readEscrowSecretPolicy(ctx, common, id)
		if err != nil {
			return accessCustodyCheck{}, stagedStep("access", 5, err)
		}
		policy, err := iamParsePolicy(raw)
		recorded, known := p.escrow.policies[sink.Key]
		if err != nil || !known {
			return accessCustodyCheck{}, stagedStep("access", 6, errDeploymentHostSession)
		}
		original, err := iamParsePolicy(recorded)
		if err != nil || policy.Etag != original.Etag || !iamEqualPolicyBindings(policy, original) {
			return accessCustodyCheck{}, stagedStep("access", 7, errDeploymentHostSession)
		}
		// The full escrow listing; only each version's name and state matter here.
		raw, err = c.readEscrowVersions(ctx, common, id)
		var rows []secretVersionRow
		if err != nil {
			return accessCustodyCheck{}, stagedStep("access", 8, err)
		}
		if json.Unmarshal(raw, &rows) != nil || rows == nil {
			return accessCustodyCheck{}, stagedStep("access", 9, errDeploymentHostSession)
		}
		if receipt == nil && len(rows) != 0 {
			return accessCustodyCheck{}, stagedStep("access", 10, errDeploymentHostSession)
		}
		if receipt != nil && (len(rows) != 1 || rows[0].State != "ENABLED" || rows[0].Name != expected[sink.Key]) {
			return accessCustodyCheck{}, stagedStep("access", 11, errDeploymentHostSession)
		}
		part, _ := json.Marshal(struct {
			Key      string
			Metadata json.RawMessage
			Policy   string
			Versions []secretVersionRow
		}{sink.Key, metadata, backupHash(recorded), rows})
		parts = append(parts, part)
	}
	raw, _ := json.Marshal(parts)
	if ctx.Err() != nil {
		return accessCustodyCheck{}, stagedStep("access", 12, ctx.Err())
	}
	if !c.clock().UTC().Before(started.Add(20 * time.Second)) {
		return accessCustodyCheck{}, refusalError{errDeploymentHostSession, "access step 13 (20-second window)"}
	}
	return accessCustodyCheck{digest: backupHash(raw), observedAt: started}, nil
}
