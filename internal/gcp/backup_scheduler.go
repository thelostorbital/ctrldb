// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"encoding/json"
	"time"
)

type backupSchedulerBody struct {
	Name            string `json:"name"`
	Description     string `json:"description"`
	Schedule        string `json:"schedule"`
	TimeZone        string `json:"timeZone"`
	AttemptDeadline string `json:"attemptDeadline"`
	RetryConfig     struct {
		RetryCount         int64  `json:"retryCount"`
		MaxRetryDuration   string `json:"maxRetryDuration"`
		MinBackoffDuration string `json:"minBackoffDuration"`
		MaxBackoffDuration string `json:"maxBackoffDuration"`
		MaxDoublings       int64  `json:"maxDoublings"`
	} `json:"retryConfig"`
	HTTPTarget struct {
		URI        string            `json:"uri"`
		HTTPMethod string            `json:"httpMethod"`
		Headers    map[string]string `json:"headers"`
		Body       string            `json:"body"`
		OAuthToken struct {
			ServiceAccountEmail string `json:"serviceAccountEmail"`
			Scope               string `json:"scope"`
		} `json:"oauthToken"`
	} `json:"httpTarget"`
}

type backupSchedulerWire struct {
	backupSchedulerBody
	State          string `json:"state"`
	UserUpdateTime string `json:"userUpdateTime"`
}

// BackupSchedulerObservation is configuration evidence, not proof of original
// resource ownership, safe deletion, token delegation, delivery or quiescence.
// Scheduler exposes no immutable resource UID or conditional-delete etag.
type BackupSchedulerObservation struct {
	Name, State, BindingSHA256, SHA256 string
	UserUpdateTime, ObservedAt         time.Time
}

func backupSchedulerDefaults() backupSchedulerBody {
	var b backupSchedulerBody
	b.RetryConfig.MaxRetryDuration = "0s"
	b.RetryConfig.MinBackoffDuration = "5s"
	b.RetryConfig.MaxBackoffDuration = "3600s"
	b.RetryConfig.MaxDoublings = 5
	return b
}

// CompareScheduler requires all writable Job fields, state and userUpdateTime.
// A provider projection must retain alternative target types so they cannot hide
// behind field selection. Output attempt/status telemetry is not evaluated. The
// expected timestamp must come from an independently retained provider receipt;
// matching it alone never proves ownership of a Scheduler resource.
func (p BackupTransferPlan) CompareScheduler(raw []byte, expectedUpdate, now time.Time, state string) (BackupSchedulerObservation, error) {
	if p.binding == "" || expectedUpdate.IsZero() || now.IsZero() || expectedUpdate.After(now) || (state != "PAUSED" && state != "ENABLED") {
		return BackupSchedulerObservation{}, errBackupDeny
	}
	desired := backupSchedulerDefaults()
	if json.Unmarshal(p.scheduler, &desired) != nil {
		return BackupSchedulerObservation{}, errBackupDeny
	}
	wire := backupSchedulerWire{backupSchedulerBody: backupSchedulerDefaults()}
	const keys = "name description schedule timeZone attemptDeadline retryConfig retryCount maxRetryDuration minBackoffDuration maxBackoffDuration maxDoublings httpTarget uri httpMethod headers Content-Type User-Agent body oauthToken serviceAccountEmail scope state userUpdateTime"
	if !backupAuditExactJSON(raw, keys) || decodeNetworkProviderJSON(raw, &wire) != nil || wire.State != state {
		return BackupSchedulerObservation{}, errBackupDeny
	}
	// The service supplies this documented HTTP header. Any other additional
	// header or nondefault value remains a configuration mismatch.
	if v, ok := wire.HTTPTarget.Headers["User-Agent"]; ok {
		if v != "Google-Cloud-Scheduler" {
			return BackupSchedulerObservation{}, errBackupDeny
		}
		delete(wire.HTTPTarget.Headers, "User-Agent")
	}
	observedBody, observedErr := json.Marshal(wire.backupSchedulerBody)
	desiredBody, desiredErr := json.Marshal(desired)
	if observedErr != nil || desiredErr != nil || !bytes.Equal(observedBody, desiredBody) {
		return BackupSchedulerObservation{}, errBackupDeny
	}
	updated, err := time.Parse(time.RFC3339Nano, wire.UserUpdateTime)
	if err != nil || !updated.Equal(expectedUpdate) {
		return BackupSchedulerObservation{}, errBackupDeny
	}
	wire.UserUpdateTime = updated.UTC().Format(time.RFC3339Nano)
	canonical, err := json.Marshal(wire)
	if err != nil {
		return BackupSchedulerObservation{}, errBackupDeny
	}
	return BackupSchedulerObservation{wire.Name, wire.State, p.binding, backupHash(canonical), updated.UTC(), now.UTC()}, nil
}
