// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

type applicationRotationSecretSnapshotRecord struct {
	Schema, Account, ProjectNumber, PreviousVersion, PreviousState string
	Access                                                         json.RawMessage
	State                                                          applicationSecretState
	Versions                                                       []escrowVersionWire
	Permissions                                                    []backupAccessDecision
	ObservedAt, CompletedAt, ValidUntil                            time.Time
}

type applicationRotationSecretSnapshot struct {
	record applicationRotationSecretSnapshotRecord
	access ApplicationSecretAccessObservation
	data   []byte
	digest string
}

func (o applicationRotationSecretSnapshot) fresh(now time.Time) bool {
	raw, err := json.Marshal(o.record)
	return err == nil && len(o.data) > 0 && backupHash(o.data) == o.digest && bytes.Equal(raw, o.data) && bytes.Equal(o.record.Access, o.access.JSON()) && o.access.FreshAt(now) && iamValidUTC(now) && !now.Before(o.record.CompletedAt) && now.Before(o.record.ValidUntil)
}

// Canonicalize only after the complete inventory has been independently checked
// by ObserveApplicationSecretAccess. Equality with its inventory digest binds
// these rows to those validated metadata, IAM, replication and version reads.
func applicationRotationVersionRows(raw []byte, parent, number string) ([]escrowVersionWire, error) {
	if !backupAuditExactJSON(raw, "name createTime state etag clientSpecifiedPayloadChecksum replicationStatus destroyTime scheduledDestroyTime automatic userManaged replicas location") {
		return nil, errApplicationSecretDisable
	}
	var rows []escrowVersionWire
	if decodeNetworkProviderJSON(raw, &rows) != nil || len(rows) == 0 {
		return nil, errApplicationSecretDisable
	}
	seen := map[string]bool{}
	for i := range rows {
		_, name, ok := escrowVersionIdentity(rows[i].Name, parent, number)
		if !ok || seen[name] {
			return nil, errApplicationSecretDisable
		}
		seen[name] = true
		rows[i].Name = name
		if rows[i].Replication.UserManaged != nil {
			slices.SortFunc(rows[i].Replication.UserManaged.Replicas, func(a, b struct {
				Location string `json:"location"`
			}) int {
				return strings.Compare(a.Location, b.Location)
			})
		}
	}
	slices.SortFunc(rows, func(a, b escrowVersionWire) int {
		x, _, _ := escrowVersionIdentity(a.Name, parent, number)
		y, _, _ := escrowVersionIdentity(b.Name, parent, number)
		if x < y {
			return -1
		}
		if x > y {
			return 1
		}
		return 0
	})
	return rows, nil
}

type applicationRotationSecretReads struct {
	identity   func(context.Context) (string, error)
	access     func(context.Context) (ApplicationSecretAccessObservation, error)
	versions   func(context.Context) ([]byte, error)
	permission func(context.Context, sdkIAMContextTarget) ([]byte, error)
}

// Read evidence only. Both full inventories and both operator permission passes
// must match. The add-only host writer and application-reader exclusions remain
// enforced by the independent access observation. No payload is ever accessed.
func observeApplicationRotationSecretSnapshot(ctx context.Context, account string, r ApplicationSecretStateRequest, old, oldState string, clock func() time.Time, ttl time.Duration, read applicationRotationSecretReads) (applicationRotationSecretSnapshot, error) {
	fail := func() (applicationRotationSecretSnapshot, error) {
		return applicationRotationSecretSnapshot{}, errApplicationSecretDisable
	}
	if ctx == nil || ctx.Err() != nil || clock == nil || ttl <= 0 || ttl > time.Minute || !iamHumanAccountPattern.MatchString(account) || read.identity == nil || read.access == nil || read.versions == nil || read.permission == nil || oldState != "ENABLED" && oldState != "DISABLED" {
		return fail()
	}
	started := clock().UTC()
	desired, profile, err := applicationSecretTarget(r, started)
	if err != nil || old == r.LatestVersion || len(r.EnabledVersions) != map[string]int{"ENABLED": 2, "DISABLED": 1}[oldState] {
		return fail()
	}
	until, last := started.Add(ttl), started
	ctx, cancel := context.WithTimeout(withFreshReads(ctx), ttl)
	defer cancel()
	current := func() bool {
		now := clock().UTC()
		ok := ctx.Err() == nil && !now.Before(last) && now.Before(until)
		last = now
		return ok
	}
	number, err := read.identity(ctx)
	if err != nil || !iamUniqueIDPattern.MatchString(number) || !current() {
		return fail()
	}
	_, oldName, ok := escrowVersionIdentity(old, profile.Secret, number)
	_, latest, latestOK := escrowVersionIdentity(r.LatestVersion, profile.Secret, number)
	if !ok || !latestOK || oldName == latest {
		return fail()
	}
	access, err := read.access(ctx)
	if err != nil || !current() || !access.FreshAt(last) || access.observedAt.Before(started) {
		return fail()
	}
	for _, bound := range []time.Time{access.validUntil, access.metadata.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	var wire struct {
		Schema, Account, ProjectNumber, ConfigurationSHA256, Profile string
		State                                                        applicationSecretState
	}
	if json.Unmarshal(access.metadata.JSON(), &wire) != nil || wire.Schema != "ApplicationSecretStateV1" || wire.Account != account || wire.ProjectNumber != number || wire.ConfigurationSHA256 != desired.SHA256() || wire.Profile != profile.Name || wire.State.Sink.Identity != r.Original || wire.State.LatestVersion != latest {
		return fail()
	}
	parent := strings.Split(oldName, "/versions/")[0]
	record := applicationRotationSecretSnapshotRecord{Schema: "ApplicationRotationSecretSnapshotV1", Account: account, ProjectNumber: number, PreviousVersion: oldName, PreviousState: oldState, Access: access.JSON(), State: wire.State, ObservedAt: started, ValidUntil: until}
	for round := 0; round < 2; round++ {
		raw, err := read.versions(ctx)
		if err != nil || !current() || !access.FreshAt(last) {
			return fail()
		}
		rows, err := applicationRotationVersionRows(raw, profile.Secret, number)
		encoded, marshalErr := json.Marshal(rows)
		if err != nil || marshalErr != nil || backupHash(encoded) != wire.State.InventorySHA256 {
			return fail()
		}
		found := false
		for _, row := range rows {
			if row.Name == oldName {
				found = row.State == oldState && row.Checksum && row.Destroyed == nil && row.ScheduledDestroy == nil && applicationVersionETagValid(row.Etag)
			}
		}
		if !found || round > 0 && !sameGrowthRecord(rows, record.Versions) {
			return fail()
		}
		record.Versions = rows
		for index, permission := range []string{"secretmanager.versions.disable", "secretmanager.versions.enable"} {
			target := sdkIAMContextTarget{Account: account, Project: desired.Project(), ProjectNumber: number, Probe: IAMProbe{StepID: "application-rotation-secret-disable", Principal: account, Permission: permission, Expected: IAMDecisionGranted, ResourceName: oldName, FullResourceName: "//secretmanager.googleapis.com/" + parent, ResourceService: "secretmanager.googleapis.com", ResourceType: "secretmanager.googleapis.com/SecretVersion"}}
			if !target.valid() {
				return fail()
			}
			raw, err := read.permission(ctx, target)
			if err != nil || !current() || !access.FreshAt(last) {
				return fail()
			}
			decision, err := parseBackupAccessDecision(raw, target, backupAccessGranted)
			if err != nil || round > 0 && decision != record.Permissions[index] {
				return fail()
			}
			if round == 0 {
				record.Permissions = append(record.Permissions, decision)
			}
		}
	}
	after, err := read.identity(ctx)
	if err != nil || after != number || !current() || !access.FreshAt(last) {
		return fail()
	}
	record.CompletedAt = last
	data, err := json.Marshal(record)
	out := applicationRotationSecretSnapshot{record: record, access: access, data: data, digest: backupHash(data)}
	if err != nil || !current() || !out.fresh(last) {
		return fail()
	}
	return out, nil
}

func (c *ReadClient) readApplicationRotationSecretSnapshot(ctx context.Context, account string, r ApplicationSecretStateRequest, old, state string) (applicationRotationSecretSnapshot, error) {
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || c.evidenceTTL <= 0 {
		return applicationRotationSecretSnapshot{}, errApplicationSecretDisable
	}
	common := commandContext{account: account, project: r.Configuration.Project()}
	id := strings.TrimPrefix(r.Original.Name, "projects/"+common.project+"/secrets/")
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit}
	return observeApplicationRotationSecretSnapshot(ctx, account, r, old, state, c.clock, min(c.evidenceTTL, time.Minute), applicationRotationSecretReads{
		identity: func(ctx context.Context) (string, error) {
			identity, err := c.readSDKIdentity(withFreshReads(ctx), common)
			return identity.projectNumber, err
		},
		access: func(ctx context.Context) (ApplicationSecretAccessObservation, error) {
			return c.ObserveApplicationSecretAccess(ctx, account, r)
		},
		versions: func(ctx context.Context) ([]byte, error) {
			// Complete version inventory through the official Secret Manager
			// client; the project number binds the numeric version names.
			identity, err := c.readSDKIdentity(withFreshReads(ctx), common)
			if err != nil {
				return nil, err
			}
			return c.readEscrowVersions(withFreshReads(ctx), identity, id)
		},
		permission: func(ctx context.Context, t sdkIAMContextTarget) ([]byte, error) {
			raw, err := backupAccessReader{client: c, request: request}.googleContextIAM(ctx, t)
			if err != nil || raw.Stderr.String() != "" || ctx.Err() != nil {
				return nil, errApplicationSecretDisable
			}
			return bytes.Clone(raw.Stdout), nil
		},
	})
}

func (o applicationRotationSecretSnapshot) disableTarget(r ApplicationSecretStateRequest, now time.Time) (sdkApplicationSecretDisableTarget, error) {
	_, _, requestErr := applicationSecretTarget(r, now)
	if requestErr != nil || r.Original != o.record.State.Sink.Identity || !o.fresh(now) || o.record.PreviousState != "ENABLED" {
		return sdkApplicationSecretDisableTarget{}, errApplicationSecretDisable
	}
	for _, row := range o.record.Versions {
		if row.Name == o.record.PreviousVersion {
			t := sdkApplicationSecretDisableTarget{Account: o.record.Account, Project: r.Configuration.Project(), ProjectNumber: o.record.ProjectNumber, Environment: r.Configuration.Environment(), Profile: r.Profile, Version: row.Name, Etag: row.Etag, CreatedAt: row.Created}
			if t.valid() {
				return t, nil
			}
		}
	}
	return sdkApplicationSecretDisableTarget{}, errApplicationSecretDisable
}

func parseApplicationSecretDisabled(raw []byte, target sdkApplicationSecretDisableTarget, before escrowVersionWire, now time.Time) (escrowVersionWire, error) {
	fail := func() (escrowVersionWire, error) { return escrowVersionWire{}, errApplicationSecretDisable }
	if !target.valid() || !iamValidUTC(now) || now.Before(target.CreatedAt) || before.Name != target.Version || before.Etag != target.Etag || before.Created != target.CreatedAt || before.State != "ENABLED" || before.Destroyed != nil || before.ScheduledDestroy != nil || !before.Checksum {
		return fail()
	}
	parent := strings.Split(target.Version, "/versions/")[0]
	rows, err := applicationRotationVersionRows(append(append([]byte{'['}, raw...), ']'), parent, target.ProjectNumber)
	if err != nil || len(rows) != 1 {
		return fail()
	}
	row := rows[0]
	if row.Name != target.Version || row.State != "DISABLED" || row.Etag == before.Etag || !applicationVersionETagValid(row.Etag) || row.Destroyed != nil || row.ScheduledDestroy != nil {
		return fail()
	}
	expected := before
	expected.State, expected.Etag = "DISABLED", row.Etag
	if !sameGrowthRecord(row, expected) {
		return fail()
	}
	return row, nil
}

func applicationSecretDisableReadback(before, after applicationRotationSecretSnapshot, disabled escrowVersionWire, now time.Time) bool {
	if !before.fresh(now) || !after.fresh(now) || after.record.ObservedAt.Before(before.record.CompletedAt) || before.record.PreviousState != "ENABLED" || after.record.PreviousState != "DISABLED" || before.record.PreviousVersion != after.record.PreviousVersion || disabled.Name != before.record.PreviousVersion || disabled.State != "DISABLED" || before.record.Account != after.record.Account || before.record.ProjectNumber != after.record.ProjectNumber || before.record.State.Sink != after.record.State.Sink || before.record.State.PolicySHA256 != after.record.State.PolicySHA256 || before.record.State.RoleSHA256 != after.record.State.RoleSHA256 || before.record.State.LatestVersion != after.record.State.LatestVersion || len(before.record.Versions) != len(after.record.Versions) {
		return false
	}
	for index, row := range before.record.Versions {
		expected := row
		if row.Name == disabled.Name {
			expected = disabled
		}
		if !sameGrowthRecord(expected, after.record.Versions[index]) {
			return false
		}
	}
	return true
}
