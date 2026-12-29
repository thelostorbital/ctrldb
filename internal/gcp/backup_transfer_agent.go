// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"encoding/json"
	"time"
)

// BackupTransferAgentIdentity binds an authoritative service response to the
// project used for that request. It does not prove session creation, customer
// ownership, current permissions or permission to delete Google's identity.
type BackupTransferAgentIdentity struct {
	Project, ProjectNumber, Email, SubjectID, SHA256 string
	ObservedAt                                       time.Time
}

// ParseBackupTransferAgent consumes a response already captured by an explicitly
// authorized initialization step. It never calls googleServiceAccounts.get:
// that endpoint may create an identity and does not belong in a read observer.
// The project-number mapping must come from verified project discovery.
func ParseBackupTransferAgent(raw []byte, project, projectNumber string, now time.Time) (BackupTransferAgentIdentity, error) {
	if !runProjectPattern.MatchString(project) || !iamUniqueIDPattern.MatchString(projectNumber) || now.IsZero() || len(raw) > 4096 || !backupAuditExactJSON(raw, "accountEmail subjectId") {
		return BackupTransferAgentIdentity{}, errBackupDeny
	}
	var wire struct {
		Email     string `json:"accountEmail"`
		SubjectID string `json:"subjectId"`
	}
	if decodeNetworkProviderJSON(raw, &wire) != nil || wire.Email != "project-"+projectNumber+"@storage-transfer-service.iam.gserviceaccount.com" || !iamUniqueIDPattern.MatchString(wire.SubjectID) {
		return BackupTransferAgentIdentity{}, errBackupDeny
	}
	canonical, err := json.Marshal(struct{ Project, ProjectNumber, Email, SubjectID string }{project, projectNumber, wire.Email, wire.SubjectID})
	if err != nil {
		return BackupTransferAgentIdentity{}, errBackupDeny
	}
	return BackupTransferAgentIdentity{project, projectNumber, wire.Email, wire.SubjectID, backupHash(canonical), now.UTC()}, nil
}
