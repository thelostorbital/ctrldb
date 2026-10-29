// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// HostBackupIdentity binds a freshly observed original guest to its enabled
// original service account and cloud-platform scope. IAM permissions, storage
// protections and approval remain separate gates; this cannot authorize writes.
type HostBackupIdentity struct {
	target                 HostDiskTarget
	writer                 IAMServiceAccountObservation
	observedAt, validUntil time.Time
	digest                 string
}

func (b HostBackupIdentity) MatchesHost(r hostoperation.Request, writer IAMServiceAccountObservation, now time.Time) bool {
	binding := HostDiskBinding{target: b.target, observedAt: b.observedAt, validUntil: b.validUntil}
	return b.digest != "" && b.writer == writer && binding.MatchesHost(r, now)
}
func (b HostBackupIdentity) SHA256() string        { return b.digest }
func (b HostBackupIdentity) ObservedAt() time.Time { return b.observedAt }
func (b HostBackupIdentity) ValidUntil() time.Time { return b.validUntil }

type hostBackupIdentityWire struct {
	hostInstanceWire
	ServiceAccounts []struct {
		Email  string   `json:"email"`
		Scopes []string `json:"scopes"`
	} `json:"serviceAccounts"`
}

const hostBackupIdentityProjection = hostInstanceProjection + ",serviceAccounts[].email,serviceAccounts[].scopes"

func parseHostBackupIdentity(raw []byte, target HostDiskTarget, writer IAMServiceAccountObservation) (hostBackupIdentityWire, error) {
	var w hostBackupIdentityWire
	if decodeHostDiskJSON(raw, &w) != nil || !w.matches(target) || len(w.ServiceAccounts) != 1 || w.ServiceAccounts[0].Email != writer.Email || len(w.ServiceAccounts[0].Scopes) != 1 || w.ServiceAccounts[0].Scopes[0] != "https://www.googleapis.com/auth/cloud-platform" {
		return hostBackupIdentityWire{}, errBackupDeny
	}
	return w, nil
}

// ObserveHostBackupIdentity performs repeated numeric-instance and numeric-SA
// reads, checking the original name/creation time, attachments and SA revision.
// It does not change scopes, attach an account, mint a token or mutate IAM.
func (c *ReadClient) ObserveHostBackupIdentity(ctx context.Context, target HostDiskTarget, writer IAMServiceAccountObservation) (HostBackupIdentity, error) {
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return HostBackupIdentity{}, errBackupDeny
	}
	started := c.clock().UTC()
	if !validHostDiskTarget(target, started) || writer.ProjectID != target.Project || !iamServiceAccountEmailPattern.MatchString(writer.Email) || !iamUniqueIDPattern.MatchString(writer.UniqueID) || writer.Disabled || writer.Etag == "" {
		return HostBackupIdentity{}, errBackupDeny
	}
	encoded, err := json.Marshal(writer)
	if err != nil {
		return HostBackupIdentity{}, errBackupDeny
	}
	expected, err := iamParseServiceAccount(encoded, target.Project, writer.Email)
	if err != nil || expected != writer {
		return HostBackupIdentity{}, errBackupDeny
	}
	until := started.Add(c.evidenceTTL)
	if cap := started.Add(hostBindingMaxLifetime); cap.Before(until) {
		until = cap
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: target.Account, project: target.Project, zone: target.Zone})
	if err != nil {
		return HostBackupIdentity{}, err
	}
	var prior []byte
	for pass := 0; pass < 2; pass++ {
		raw, err := c.readHostBackupInstance(ctx, common, target.Instance.ID)
		if err != nil {
			return HostBackupIdentity{}, err
		}
		instance, err := parseHostBackupIdentity(raw, target, writer)
		if err != nil {
			return HostBackupIdentity{}, err
		}
		command := iamServiceAccountDescribeArguments(common, writer.UniqueID)
		// Both passes must observe the writer even when operation reuse is enabled.
		raw, err = c.run(withFreshReads(ctx), command.schema, command.arguments)
		if err != nil {
			return HostBackupIdentity{}, err
		}
		actual, err := iamParseServiceAccount(raw, target.Project, writer.Email)
		if err != nil || actual != writer || actual.Disabled {
			return HostBackupIdentity{}, errBackupDeny
		}
		snapshot, err := json.Marshal(struct {
			Instance hostBackupIdentityWire
			Writer   IAMServiceAccountObservation
		}{instance, actual})
		if err != nil || pass == 1 && !bytes.Equal(prior, snapshot) {
			return HostBackupIdentity{}, errBackupDeny
		}
		prior = snapshot
	}
	now := c.clock().UTC()
	if ctx.Err() != nil || now.Before(started) || !now.Before(until) {
		return HostBackupIdentity{}, errBackupDeny
	}
	return HostBackupIdentity{target, writer, started, until, backupHash(prior)}, nil
}
