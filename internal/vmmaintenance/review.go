// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
// Package vmmaintenance defines the shared closed VM review wire format.
// Parsing this format does not validate a provisioning plan or grant authority.
package vmmaintenance

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"
)

const MaxReviewBytes = (8 << 20) + (64 << 10)

type Identity struct {
	Name      string    `json:"name"`
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"createdAt"`
}

// Cost shows both running and retained infrastructure charges.
// Stopping compute does not erase storage/network charges. These forecasts
// must be independently repriced at execution; imported hashes prove no price.
type Cost struct {
	Currency               string    `json:"currency"`
	Month                  time.Time `json:"month"`
	Seconds                int64     `json:"seconds"`
	RunningMonthlyMicros   int64     `json:"runningMonthlyMicros"`
	RetainedMonthlyMicros  int64     `json:"retainedMonthlyMicros"`
	RunningForecastSHA256  string    `json:"runningForecastSha256"`
	RetainedForecastSHA256 string    `json:"retainedForecastSha256"`
	ObservedAt             time.Time `json:"observedAt"`
	ValidUntil             time.Time `json:"validUntil"`
}

// Review describes one stop, start or restart of the same owned
// single-node VM and disks. The executor must read the complete operation chain
// and original creation records; hashes and names are not custody evidence.
// Stop ends in TERMINATED. Start requires a verified preceding stop. Restart
// retains one owner through shutdown, startup and renewed protection checks.
type Review struct {
	Schema                       string          `json:"schema"`
	Action                       string          `json:"action"`
	Account                      string          `json:"account"`
	Project                      string          `json:"project"`
	ProjectNumber                string          `json:"projectNumber"`
	Environment                  string          `json:"environment"`
	OperationID                  string          `json:"operationId"`
	ApplyOperationID             string          `json:"applyOperationId"`
	ApplyApprovalSHA256          string          `json:"applyApprovalSha256"`
	ApplyApprovedAt              time.Time       `json:"applyApprovedAt"`
	ApplyPlan                    json.RawMessage `json:"applyPlan"`
	PreviousOperationID          string          `json:"previousOperationId"`
	PreviousKind                 string          `json:"previousKind"`
	PreviousCompletionSHA256     string          `json:"previousCompletionSha256"`
	PreviousGrowthOperationID    string          `json:"previousGrowthOperationId,omitempty"`
	PreviousGrowthSHA256         string          `json:"previousGrowthSha256,omitempty"`
	Zone                         string          `json:"zone"`
	MachineType                  string          `json:"machineType"`
	Instance                     Identity        `json:"instance"`
	BootDisk                     Identity        `json:"bootDisk"`
	DataDisk                     Identity        `json:"dataDisk"`
	BootSizeGiB                  int64           `json:"bootSizeGiB"`
	BootType                     string          `json:"bootType"`
	DataSizeGiB                  int64           `json:"dataSizeGiB"`
	DataType                     string          `json:"dataType"`
	DeviceName                   string          `json:"deviceName"`
	Stack                        string          `json:"stack"`
	MountPoint                   string          `json:"mountPoint"`
	FilesystemUUID               string          `json:"filesystemUUID"`
	OriginalVolumeSHA256         string          `json:"originalVolumeSha256"`
	InstanceStatus               string          `json:"instanceStatus"`
	DeletionProtection           bool            `json:"deletionProtection"`
	BootDiskAutoDelete           bool            `json:"bootDiskAutoDelete"`
	DataDiskAutoDelete           bool            `json:"dataDiskAutoDelete"`
	EnrollmentSHA256             string          `json:"enrollmentSha256"`
	ServiceEvidenceSHA256        string          `json:"serviceEvidenceSha256"`
	ResourceObservationSHA256    string          `json:"resourceObservationSha256"`
	RecoveryOperationID          string          `json:"recoveryOperationId"`
	RecoverySHA256               string          `json:"recoverySha256"`
	Cost                         Cost            `json:"cost"`
	DowntimeAcknowledged         bool            `json:"downtimeAcknowledged"`
	PITREnabled                  bool            `json:"pitrEnabled"`
	PITRGapAcknowledged          bool            `json:"pitrGapAcknowledged"`
	RecurringChargesAcknowledged bool            `json:"recurringChargesAcknowledged"`
	ManualRecoveryOnFailure      bool            `json:"manualRecoveryOnFailure"`
	CreatedAt                    time.Time       `json:"createdAt"`
	ValidUntil                   time.Time       `json:"validUntil"`
}

// Parse checks only the closed, canonical encoding. Callers must separately
// validate their own semantic requirements and independently establish custody.
func Parse(raw []byte) (Review, error) {
	fail := func() (Review, error) { return Review{}, errors.New("invalid VM maintenance review encoding") }
	if len(raw) == 0 || len(raw) > MaxReviewBytes {
		return fail()
	}
	var r Review
	if json.Unmarshal(raw, &r) != nil {
		return fail()
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, raw) {
		return fail()
	}
	return r, nil
}
