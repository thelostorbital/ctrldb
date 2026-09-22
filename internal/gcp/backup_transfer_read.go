// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"time"
)

// BackupTransferObservation binds matching job reads to matching protected
// storage observations. AccessSHA256 binds complete policy evaluations in the
// combined replication read. It does not prove copying, runtime authorization,
// token minting, operation quiescence or mutation authority. Scheduler, RunRole
// Delegation and RunGrant are populated only by ObserveBackupReplication.
type BackupTransferObservation struct {
	Job                 BackupTransferJobObservation
	Scheduler           BackupSchedulerObservation
	RunRole             BackupRunRoleObservation
	Delegation          BackupDelegationObservation
	RunGrant            BackupRunGrantObservation
	ConfigurationSHA256 string
	AccessSHA256        string
	ObservedAt          time.Time
}

// ObserveBackupTransfer uses the pinned SDK and one outer freshness budget.
// Original creation time must be supplied from durable original-job evidence.
// As with other bracketed reads, this is not an atomic provider snapshot.
func (client *ReadClient) ObserveBackupTransfer(ctx context.Context, account string, r BackupConfigurationRequest, name string, originalCreated time.Time, status string) (BackupTransferObservation, error) {
	return client.observeBackupTransfer(ctx, account, r, name, originalCreated, status, nil)
}

// BackupReplicationRequest binds the original provider receipts and explicit
// states to one manifest. These inputs must never be inferred from a matching
// current name. They do not by themselves establish resource ownership.
type BackupReplicationRequest struct {
	Configuration                          BackupConfigurationRequest
	Name                                   string
	TransferCreatedAt, SchedulerUpdateTime time.Time
	TransferStatus, SchedulerState         string
	RunRoleID, RunRoleEtag                 string
	DelegationOperator                     string
	RunPolicyEtag                          string
	RunGrantEnabled                        bool
}

type backupReplicationExpectation struct {
	at               time.Time
	state            string
	roleID, roleEtag string
	operator         string
	policyEtag       string
	runGrant         bool
}

// ObserveBackupReplication checks transfer, scheduler and protected storage in
// one bracket, including the direct transfer-identity delegation policy.
// It does not attest delivery, effective token access or active operations.
func (client *ReadClient) ObserveBackupReplication(ctx context.Context, account string, r BackupReplicationRequest) (BackupTransferObservation, error) {
	if !iamEtagPattern.MatchString(r.RunPolicyEtag) || (r.SchedulerState == "ENABLED" && !r.RunGrantEnabled) || !accountPattern.MatchString(r.DelegationOperator) || !iamRoleIDPattern.MatchString(r.RunRoleID) || !iamEtagPattern.MatchString(r.RunRoleEtag) || r.SchedulerUpdateTime.IsZero() || (r.SchedulerState != "PAUSED" && r.SchedulerState != "ENABLED") {
		return BackupTransferObservation{}, errBackupDeny
	}
	return client.observeBackupTransfer(ctx, account, r.Configuration, r.Name, r.TransferCreatedAt, r.TransferStatus, &backupReplicationExpectation{r.SchedulerUpdateTime, r.SchedulerState, r.RunRoleID, r.RunRoleEtag, r.DelegationOperator, r.RunPolicyEtag, r.RunGrantEnabled})
}

func (client *ReadClient) observeBackupTransfer(ctx context.Context, account string, r BackupConfigurationRequest, name string, originalCreated time.Time, status string, scheduler *backupReplicationExpectation) (BackupTransferObservation, error) {
	if client == nil || client.boundary == nil || client.clock == nil || client.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(account) || originalCreated.IsZero() || (status != "ENABLED" && status != "DISABLED") {
		return BackupTransferObservation{}, errBackupDeny
	}
	plan, err := RenderBackupTransfer(r, name)
	if err != nil {
		return BackupTransferObservation{}, err
	}
	started := client.clock().UTC()
	if started.IsZero() || originalCreated.After(started) || (scheduler != nil && scheduler.at.After(started)) {
		return BackupTransferObservation{}, errBackupDeny
	}
	ctx, cancel := context.WithTimeout(ctx, client.evidenceTTL)
	defer cancel()
	before, err := client.ObserveBackupConfiguration(ctx, account, r)
	if err != nil {
		return BackupTransferObservation{}, err
	}
	configuration, err := normalizeBackupConfiguration(before, started)
	if err != nil {
		return BackupTransferObservation{}, err
	}
	common := commandContext{account: account, project: r.Home.Configuration.Project(), projectNumber: r.Home.ProjectNumber}
	var accessReader backupAccessReader
	if scheduler != nil {
		accessReader, err = client.prepareBackupAccessReader(ctx, common)
		if err != nil {
			return BackupTransferObservation{}, err
		}
	}
	var previous BackupTransferJobObservation
	var previousScheduler BackupSchedulerObservation
	var previousRole BackupRunRoleObservation
	var previousDelegation BackupDelegationObservation
	var previousGrant BackupRunGrantObservation
	var previousAccess string
	for i := 0; i < 2; i++ {
		raw, err := client.run(ctx, "BackupTransferJob", globalArguments(common, "transfer", "jobs", "describe", "transferJobs/"+name, "--format=json"))
		if err != nil {
			return BackupTransferObservation{}, errBackupDeny
		}
		job, err := plan.CompareJob(raw, originalCreated, client.clock().UTC(), status)
		if err != nil {
			return BackupTransferObservation{}, err
		}
		job.ObservedAt = started
		if i > 0 && job != previous {
			return BackupTransferObservation{}, errBackupDeny
		}

		if scheduler != nil {
			observed, err := client.readBackupScheduler(ctx, common, r.Home.Configuration.Region(), name, plan, *scheduler)
			if err != nil {
				return BackupTransferObservation{}, err
			}
			observed.ObservedAt = started
			if i > 0 && observed != previousScheduler {
				return BackupTransferObservation{}, errBackupDeny
			}
			role, err := client.readBackupRunRole(ctx, common, plan, scheduler.roleID, scheduler.roleEtag)
			if err != nil {
				return BackupTransferObservation{}, err
			}
			role.ObservedAt = started
			if i > 0 && role != previousRole {
				return BackupTransferObservation{}, errBackupDeny
			}

			delegation, err := client.readBackupDelegation(ctx, common, r, scheduler.operator)
			if err != nil {
				return BackupTransferObservation{}, err
			}
			delegation.ObservedAt = started
			if i > 0 && delegation != previousDelegation {
				return BackupTransferObservation{}, errBackupDeny
			}

			grant, err := client.readBackupRunGrant(ctx, common, r, *scheduler)
			if err != nil {
				return BackupTransferObservation{}, err
			}
			grant.ObservedAt = started
			if i > 0 && grant != previousGrant {
				return BackupTransferObservation{}, errBackupDeny
			}

			access, err := accessReader.readBackupReplicationAccess(ctx, r, *scheduler)
			if err != nil {
				return BackupTransferObservation{}, err
			}
			if i > 0 && access != previousAccess {
				return BackupTransferObservation{}, errBackupDeny
			}
			previousAccess = access
			previousGrant = grant
			previousDelegation = delegation
			previousRole = role
			previousScheduler = observed
		}
		previous = job
	}
	after, err := client.ObserveBackupConfiguration(ctx, account, r)
	if err != nil {
		return BackupTransferObservation{}, err
	}
	current, err := normalizeBackupConfiguration(after, started)
	finished := client.clock().UTC()
	if err != nil || current != configuration || ctx.Err() != nil || finished.Before(started) || !finished.Before(started.Add(client.evidenceTTL)) {
		return BackupTransferObservation{}, errBackupDeny
	}
	data, err := json.Marshal(configuration)
	if err != nil {
		return BackupTransferObservation{}, errBackupDeny
	}
	return BackupTransferObservation{Job: previous, Scheduler: previousScheduler, RunRole: previousRole, Delegation: previousDelegation, RunGrant: previousGrant, AccessSHA256: previousAccess, ConfigurationSHA256: backupHash(data), ObservedAt: started}, nil
}

// Include every writable field and alternative target: projecting only the
// desired HTTP subfields could conceal a foreign target or authorization mode.
const backupSchedulerProjection = "json(name,description,schedule,timeZone,userUpdateTime,state,retryConfig,attemptDeadline,httpTarget,pubsubTarget,appEngineHttpTarget)"

func (client *ReadClient) readBackupScheduler(ctx context.Context, common commandContext, region, name string, plan BackupTransferPlan, expected backupReplicationExpectation) (BackupSchedulerObservation, error) {
	locations, err := client.run(ctx, "BackupSchedulerLocations", globalArguments(common, "scheduler", "locations", "list", "--format=json(locationId)"))
	if err != nil || requireBackupSchedulerLocation(locations, region) != nil {
		return BackupSchedulerObservation{}, errBackupDeny
	}
	raw, err := client.run(ctx, "BackupScheduler", globalArguments(common, "scheduler", "jobs", "describe", name, "--location="+region, "--format="+backupSchedulerProjection))
	if err != nil {
		return BackupSchedulerObservation{}, errBackupDeny
	}
	return plan.CompareScheduler(raw, expected.at, client.clock().UTC(), expected.state)
}
