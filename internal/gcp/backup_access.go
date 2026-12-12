// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

type backupAccessExpectation string

const (
	backupAccessGranted backupAccessExpectation = "granted"
	backupAccessDenied  backupAccessExpectation = "explicit-deny"
	backupAccessNoGrant backupAccessExpectation = "no-allow-grant"
)

type backupAccessDecision struct {
	Overall, Allow, Deny, Boundary string
	Evaluation                     diskLabelIAMWire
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
			// Only the class writer is excepted from object deletion (D-095/D-118):
			// PBM on home and faithful mirroring on DR, where an overwrite needs
			// delete. Every other identity, including the other writer, is denied.
			expectation := backupAccessDenied
			if principal == request.Writer.Email {
				expectation = backupAccessGranted
			}
			add(principal, "storage.objects.delete", bucket+"/objects/"+prefix+"/ctrldb-permission-probe", "Object", expectation)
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

// The shared reader serves the whole closed permission matrix.
// Callers bracket it with fresh identity/configuration reads and their original
// deadline. It does not create resources or read secret/object payloads.
type backupAccessReader struct {
	client  *ReadClient
	common  commandContext
	request runner.Request
}

func (c *ReadClient) prepareBackupAccessReader(ctx context.Context, common commandContext) (backupAccessReader, error) {
	if c == nil || c.boundary == nil || ctx == nil || ctx.Err() != nil || !iamHumanAccountPattern.MatchString(common.account) || !runProjectPattern.MatchString(common.project) || !iamUniqueIDPattern.MatchString(common.projectNumber) {
		return backupAccessReader{}, errBackupDeny
	}
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit}
	return backupAccessReader{c, common, request}, nil
}
func (r backupAccessReader) readDecisionWire(ctx context.Context, probe backupAccessProbe) (diskLabelIAMWire, error) {
	if r.client == nil || ctx == nil || ctx.Err() != nil {
		return diskLabelIAMWire{}, errBackupDeny
	}
	target := sdkIAMContextTarget{Account: r.common.account, Project: r.common.project, ProjectNumber: r.common.projectNumber, Probe: probe.Probe}
	raw, err := r.client.reusedRead(ctx, "iam", target, nil, func() (runner.Result, error) {
		return r.googleContextIAM(ctx, target)

	})
	if err != nil || raw.Stderr.String() != "" || ctx.Err() != nil {
		return diskLabelIAMWire{}, errBackupDeny
	}
	return parseIAMContextWire(raw.Stdout, target)
}

func (r backupAccessReader) readDecision(ctx context.Context, probe backupAccessProbe) (backupAccessDecision, error) {
	wire, err := r.readDecisionWire(ctx, probe)
	if err != nil || !backupAccessMatches(wire.Decision, probe.Expectation) {
		return backupAccessDecision{}, errBackupDeny
	}
	d := wire.Decision
	return backupAccessDecision{d.Overall, d.Allow, d.Deny, d.Boundary, wire}, nil
}

// PAB restriction is not an IAM deny rule and cannot prove backup protection.
// Likewise, a deny/PAB restriction cannot substitute for an absent allow grant.
// Every component must be known, even when another component decides access.
func parseBackupAccessDecision(raw []byte, target sdkIAMContextTarget, expected backupAccessExpectation) (backupAccessDecision, error) {
	wire, err := parseIAMContextWire(raw, target)
	if err != nil {
		return backupAccessDecision{}, errBackupDeny
	}
	if !backupAccessMatches(wire.Decision, expected) {
		return backupAccessDecision{}, errBackupDeny
	}
	d := wire.Decision
	return backupAccessDecision{d.Overall, d.Allow, d.Deny, d.Boundary, wire}, nil
}

func backupAccessMatches(d projectIAMDecision, expected backupAccessExpectation) bool {
	knownAllow := d.Allow == "ALLOW_ACCESS_STATE_GRANTED" || d.Allow == "ALLOW_ACCESS_STATE_NOT_GRANTED"
	knownDeny := d.Deny == "DENY_ACCESS_STATE_DENIED" || d.Deny == "DENY_ACCESS_STATE_NOT_DENIED"
	knownBoundary := d.Boundary == "PAB_ACCESS_STATE_ALLOWED" || d.Boundary == "PAB_ACCESS_STATE_NOT_ALLOWED" || d.Boundary == "PAB_ACCESS_STATE_NOT_ENFORCED"
	if !knownAllow || !knownDeny || !knownBoundary {
		return false
	}
	switch expected {
	case backupAccessGranted:
		return d.granted()
	case backupAccessDenied:
		return d.Overall == "CANNOT_ACCESS" && d.Deny == "DENY_ACCESS_STATE_DENIED"
	case backupAccessNoGrant:
		return d.Overall == "CANNOT_ACCESS" && d.Allow == "ALLOW_ACCESS_STATE_NOT_GRANTED"
	}
	return false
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
		return BackupAccessObservation{}, backupAccessStep(1, errBackupDeny)
	}
	binding, err := backupConfigurationRequestBinding(r)
	if err != nil {
		return BackupAccessObservation{}, backupAccessStep(2, err)
	}
	probes, err := backupAccessProbes(account, r)
	if err != nil {
		return BackupAccessObservation{}, backupAccessStep(3, err)
	}
	started := client.clock().UTC()
	if started.IsZero() {
		return BackupAccessObservation{}, backupAccessStep(4, errBackupDeny)
	}
	ctx, cancel := context.WithTimeout(ctx, client.evidenceTTL)
	defer cancel()
	before, err := client.ObserveBackupConfiguration(ctx, account, r)
	if err != nil {
		return BackupAccessObservation{}, backupAccessStep(5, err)
	}
	configuration, err := normalizeBackupConfiguration(before, started)
	if err != nil {
		return BackupAccessObservation{}, backupAccessStep(6, err)
	}
	type row struct {
		Probe           backupAccessProbe
		Decision        *backupAccessDecision  `json:",omitempty"`
		PolicyBoundDeny *backupPolicyBoundDeny `json:",omitempty"`
		WriterNoDeny    *backupWriterNoDeny    `json:",omitempty"`
	}
	rows := make([]row, len(probes))
	common := commandContext{account: account, project: r.Home.Configuration.Project(), projectNumber: r.Home.ProjectNumber}
	access, err := client.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return BackupAccessObservation{}, backupAccessStep(7, err)
	}
	err = runBackupAccessProbes(ctx, len(probes), func(ctx context.Context, index int) error {
		probe := probes[index]
		var err error
		var decision backupAccessDecision
		var proof *backupPolicyBoundDeny
		var writerProof *backupWriterNoDeny
		if probe.Expectation == backupAccessDenied {
			var bound backupPolicyBoundDeny
			bound, err = proveBackupPolicyDeny(account, probe, r, configuration, client.clock().UTC(), started.Add(client.evidenceTTL))
			if err == nil {
				proof = &bound
			}
		} else if probe.Expectation == backupAccessGranted && probe.Probe.Permission == "storage.objects.delete" {
			decision, writerProof, err = access.readBackupWriterDecision(ctx, probe, r, configuration)
		} else {
			decision, err = access.readDecision(ctx, probe)
		}
		if err != nil {
			return err
		}
		rows[index] = row{Probe: probe, PolicyBoundDeny: proof, WriterNoDeny: writerProof}
		if proof == nil {
			rows[index].Decision = &decision
		}
		return nil
	})
	if err != nil {
		return BackupAccessObservation{}, backupAccessStep(8, err)
	}
	after, err := client.ObserveBackupConfiguration(ctx, account, r)
	if err != nil {
		return BackupAccessObservation{}, backupAccessStep(9, err)
	}
	current, err := normalizeBackupConfiguration(after, started)
	finished := client.clock().UTC()
	if err != nil || configuration != current || ctx.Err() != nil || finished.Before(started) || !finished.Before(started.Add(client.evidenceTTL)) {
		return BackupAccessObservation{}, backupAccessStep(10, errBackupDeny)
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
		return BackupAccessObservation{}, backupAccessStep(11, errBackupDeny)
	}
	return BackupAccessObservation{data: data, hash: backupHash(data), requestSHA256: binding, account: account, observedAt: started, validUntil: started.Add(client.evidenceTTL)}, nil
}

// Independent permission reads share the original deadline and fixed SDK
// runtime. Bound process concurrency and join every worker before exposing any
// result or starting the final configuration read. Two reads leave capacity
// in the three-worker SDK pool for ownership renewal. Each index has one writer,
// preserving the canonical matrix order regardless of completion order.
func runBackupAccessProbes(ctx context.Context, count int, read func(context.Context, int) error) error {
	if ctx == nil || ctx.Err() != nil || count <= 0 || read == nil {
		return errBackupDeny
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var workers sync.WaitGroup
	var failed sync.Once
	var firstErr error
	for worker := 0; worker < min(2, count); worker++ {
		workers.Add(1)
		go func(offset int) {
			defer workers.Done()
			for index := offset; index < count; index += 2 {
				if ctx.Err() != nil {
					return
				}
				if err := read(ctx, index); err != nil {
					failed.Do(func() { firstErr = err; cancel() })
					return
				}
			}
		}(worker)
	}
	workers.Wait()
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

// backupAccessStep names, by number, which part of a backup access
// observation refused (fixed text), nesting a named cause. The error's text
// and identity are unchanged; only refusalStage reads the name.
func backupAccessStep(step int, err error) error {
	return stagedStep("backup access", step, err)
}

// stagedStep is stagedError for the named step of a read whose error text
// callers rely on: a nested name, a deadline, or a read failure's fixed kind
// and source.
func stagedStep(name string, step int, err error) error {
	stage := refusalStage(fmt.Sprintf("%s step %d", name, step), err)
	var read *ReadError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		stage += " > deadline"
	case errors.Is(err, context.Canceled):
		stage += " > canceled"
	case errors.As(err, &read):
		// Kind and source are fixed text set in code, never provider text.
		stage += fmt.Sprintf(" > %s read: %s", read.kind, read.source)
	}
	return stagedError{err, stage}
}
