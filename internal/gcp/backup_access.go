// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"
)

type backupAccessExpectation string

const (
	backupAccessGranted backupAccessExpectation = "granted"
	backupAccessDenied  backupAccessExpectation = "explicit-deny"
	backupAccessNoGrant backupAccessExpectation = "no-allow-grant"
)

type backupAccessDecision struct{ Overall, Allow, Deny string }

// A missing allow is not deny enforcement. Unknown partial explanations cannot
// satisfy either expectation, even if another explanation decides the outcome.
func parseBackupAccessDecision(raw []byte, expected backupAccessExpectation) (backupAccessDecision, error) {
	var wire iamTroubleshootWire
	if decodeNetworkProviderJSON(raw, &wire) != nil || !backupAuditExactJSON(raw, "overallAccessState allowPolicyExplanation allowAccessState denyPolicyExplanation denyAccessState") {
		return backupAccessDecision{}, errBackupDeny
	}
	got := backupAccessDecision{wire.Overall, wire.Allow.State, wire.Deny.State}
	switch expected {
	case backupAccessGranted:
		if got.Overall == "CAN_ACCESS" && got.Allow == "ALLOW_ACCESS_STATE_GRANTED" && got.Deny == "DENY_ACCESS_STATE_NOT_DENIED" {
			return got, nil
		}
	case backupAccessNoGrant:
		if got.Overall == "CANNOT_ACCESS" && got.Allow == "ALLOW_ACCESS_STATE_NOT_GRANTED" && (got.Deny == "DENY_ACCESS_STATE_NOT_DENIED" || got.Deny == "DENY_ACCESS_STATE_DENIED") {
			return got, nil
		}
	case backupAccessDenied:
		if got.Overall == "CANNOT_ACCESS" && (got.Allow == "ALLOW_ACCESS_STATE_GRANTED" || got.Allow == "ALLOW_ACCESS_STATE_NOT_GRANTED") && got.Deny == "DENY_ACCESS_STATE_DENIED" {
			return got, nil
		}
	}
	return backupAccessDecision{}, errBackupDeny
}

type backupAccessProbe struct {
	Probe       IAMProbe
	Expectation backupAccessExpectation
}

// Derive a closed matrix from the validated manifest, never from caller-chosen
// permissions. Object condition context uses the PBM prefix and a fixed probe
// name; it is a policy evaluation, not an assertion that the object exists.
func backupAccessProbes(account string, r BackupConfigurationRequest) ([]backupAccessProbe, error) {
	if !iamHumanAccountPattern.MatchString(account) || validateBackupConfiguration(r) != nil {
		return nil, errBackupDeny
	}
	var wire struct {
		Spec struct {
			GCP struct {
				Identity struct{ OperatorServiceAccount, DestructiveIdentity string }
			}
			PBM struct{ Prefix string }
		}
	}
	if json.Unmarshal(r.Home.Configuration.Manifest().JSON(), &wire) != nil {
		return nil, errBackupDeny
	}
	operator := wire.Spec.GCP.Identity.OperatorServiceAccount
	destructive := wire.Spec.GCP.Identity.DestructiveIdentity
	if destructive == "user" {
		destructive = account
	}
	if !iamServiceAccountEmailPattern.MatchString(operator) || (!iamHumanAccountPattern.MatchString(destructive) && !iamServiceAccountEmailPattern.MatchString(destructive)) {
		return nil, errBackupDeny
	}
	prefix := wire.Spec.PBM.Prefix
	if prefix == "" || strings.HasPrefix(prefix, "/") || strings.HasSuffix(prefix, "/") || strings.ContainsAny(prefix, "\\%\r\n\t ") {
		return nil, errBackupDeny
	}
	for _, part := range strings.Split(prefix, "/") {
		if part == "" || part == "." || part == ".." {
			return nil, errBackupDeny
		}
	}
	principals := []string{account, operator, destructive, r.Home.Writer.Email, r.DR.Writer.Email}
	// The same human may hold the destructive role. Merge that duplicate, while
	// keeping every distinct principal/permission/resource tuple in the matrix.
	seen := map[string]bool{}
	var probes []backupAccessProbe
	for _, request := range []BackupDenyRequest{r.Home, r.DR} {
		target, err := backupTarget(request)
		if err != nil {
			return nil, err
		}
		bucket := "projects/_/buckets/" + target.bucket
		add := func(principal, permission, resourceName, resourceType string, expectation backupAccessExpectation) {
			probe := IAMProbe{StepID: request.Class, Principal: principal, Permission: permission, FullResourceName: "//storage.googleapis.com/" + bucket, ResourceName: resourceName, ResourceType: "storage.googleapis.com/" + resourceType, ResourceService: "storage.googleapis.com"}
			key := iamProbeKey(probe)
			if seen[key] {
				return
			}
			seen[key] = true
			probes = append(probes, backupAccessProbe{probe, expectation})
		}
		for _, principal := range principals {
			// Workstation/control identities must never be the standing writer.
			if (principal == account || principal == operator || principal == destructive) && (principal == r.Home.Writer.Email || principal == r.DR.Writer.Email) {
				return nil, errBackupDeny
			}
			for _, permission := range []string{"storage.buckets.delete", "storage.buckets.update", "storage.buckets.setIamPolicy", "storage.buckets.deleteTagBinding"} {
				add(principal, permission, bucket, "Bucket", backupAccessDenied)
			}
			expected := backupAccessDenied
			if principal == request.Writer.Email {
				expected = backupAccessGranted
			}
			add(principal, "storage.objects.delete", bucket+"/objects/"+prefix+"/ctrldb-permission-probe", "Object", expected)
		}
		for _, permission := range []string{"storage.objects.create", "storage.objects.get", "storage.objects.update"} {
			add(request.Writer.Email, permission, bucket+"/objects/"+prefix+"/ctrldb-permission-probe", "Object", backupAccessGranted)
		}
		add(request.Writer.Email, "storage.objects.list", bucket, "Bucket", backupAccessGranted)
		add(r.DR.Writer.Email, "storage.buckets.get", bucket, "Bucket", backupAccessGranted)
		crossWriter := r.Home.Writer.Email
		if request.Class == BackupHome {
			crossWriter = r.DR.Writer.Email
			add(crossWriter, "storage.objects.get", bucket+"/objects/"+prefix+"/ctrldb-permission-probe", "Object", backupAccessGranted)
			add(crossWriter, "storage.objects.list", bucket, "Bucket", backupAccessGranted)
		}
		for _, permission := range []string{"storage.objects.create", "storage.objects.update"} {
			add(crossWriter, permission, bucket+"/objects/"+prefix+"/ctrldb-permission-probe", "Object", backupAccessNoGrant)
		}

	}
	return probes, nil
}

// readBackupAccessDecision uses the production process boundary. HTTP errors,
// unavailable permissions and incomplete evaluations never become deny proof.
func (client *ReadClient) readBackupAccessDecision(ctx context.Context, common commandContext, probe backupAccessProbe) (backupAccessDecision, error) {
	command := iamTroubleshootArguments(common, probe.Probe)
	raw, err := client.run(ctx, command.schema, command.arguments)
	if err != nil {
		return backupAccessDecision{}, errBackupDeny
	}
	return parseBackupAccessDecision(raw, probe.Expectation)
}

// BackupAccessObservation binds evaluated decisions to unchanged configuration.
// It does not substitute for create/overwrite/delete probes or prove that any
// backup is durable or restorable. No provider mutation authority is exposed.
type BackupAccessObservation struct {
	data                         []byte
	hash, requestSHA256, account string
	observedAt, validUntil       time.Time
}

func (o BackupAccessObservation) JSON() []byte   { return bytes.Clone(o.data) }
func (o BackupAccessObservation) SHA256() string { return o.hash }

func normalizeBackupConfiguration(o BackupConfigurationObservation, at time.Time) (backupConfigurationSnapshot, error) {
	var s backupConfigurationSnapshot
	if len(o.data) == 0 || o.hash != backupHash(o.data) || json.Unmarshal(o.data, &s) != nil {
		return s, errBackupDeny
	}
	s.Home.Bucket.ObservedAt, s.Home.Deny.ObservedAt = at, at
	s.DR.Bucket.ObservedAt, s.DR.Deny.ObservedAt = at, at
	return s, nil
}

// ObserveBackupAccess evaluates every derived tuple between complete matching
// configuration reads. The outer TTL includes both reads and every evaluation.
func (client *ReadClient) ObserveBackupAccess(ctx context.Context, account string, r BackupConfigurationRequest) (BackupAccessObservation, error) {
	if client == nil || client.boundary == nil || client.clock == nil || client.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return BackupAccessObservation{}, errBackupDeny
	}
	binding, err := backupConfigurationRequestBinding(r)
	if err != nil {
		return BackupAccessObservation{}, err
	}
	probes, err := backupAccessProbes(account, r)
	if err != nil {
		return BackupAccessObservation{}, err
	}
	started := client.clock().UTC()
	if started.IsZero() {
		return BackupAccessObservation{}, errBackupDeny
	}
	ctx, cancel := context.WithTimeout(ctx, client.evidenceTTL)
	defer cancel()
	before, err := client.ObserveBackupConfiguration(ctx, account, r)
	if err != nil {
		return BackupAccessObservation{}, err
	}
	configuration, err := normalizeBackupConfiguration(before, started)
	if err != nil {
		return BackupAccessObservation{}, err
	}
	type row struct {
		Probe    backupAccessProbe
		Decision backupAccessDecision
	}
	rows := make([]row, 0, len(probes))
	common := commandContext{account: account, project: r.Home.Configuration.Project(), projectNumber: r.Home.ProjectNumber}
	for _, probe := range probes {
		decision, err := client.readBackupAccessDecision(ctx, common, probe)
		if err != nil {
			return BackupAccessObservation{}, err
		}
		rows = append(rows, row{probe, decision})
	}
	after, err := client.ObserveBackupConfiguration(ctx, account, r)
	if err != nil {
		return BackupAccessObservation{}, err
	}
	current, err := normalizeBackupConfiguration(after, started)
	finished := client.clock().UTC()
	if err != nil || configuration != current || ctx.Err() != nil || finished.Before(started) || !finished.Before(started.Add(client.evidenceTTL)) {
		return BackupAccessObservation{}, errBackupDeny
	}
	data, err := json.Marshal(struct {
		Configuration backupConfigurationSnapshot
		RequestSHA256 string
		Account       string
		ValidUntil    time.Time
		Rows          []row
		ObservedAt    time.Time
	}{configuration, binding, account, started.Add(client.evidenceTTL), rows, started})
	if err != nil {
		return BackupAccessObservation{}, errBackupDeny
	}
	return BackupAccessObservation{data: data, hash: backupHash(data), requestSHA256: binding, account: account, observedAt: started, validUntil: started.Add(client.evidenceTTL)}, nil
}
