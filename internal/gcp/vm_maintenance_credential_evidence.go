// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

// Frozen only after successful issuance. No writer can extend a consumed
// credential journal. Audit integrity survives expiry; SSH authority does not.
type maintenanceCredentialEvidence struct {
	journal                                   *deploymentWriteJournalFiles
	digest, reviewSHA, sourceSHA, approvalSHA string
	access                                    hosttransport.Request
}

func freezeMaintenanceCredential(v vmMaintenanceCredential, h *originalVMMaintenanceHistory, a control.DeploymentApproval, now time.Time) (*maintenanceCredentialEvidence, error) {
	if !v.matches(h, a, now) {
		return nil, errOSLoginCertificate
	}
	digest := maintenanceJournalDigest(v.journal.deploymentWriteJournalFiles)
	if !maintenanceNonzeroHash(digest) {
		return nil, errOSLoginCertificate
	}
	access := v.access
	target := *access.ControlRead
	access.ControlRead = &target
	return &maintenanceCredentialEvidence{v.journal.deploymentWriteJournalFiles, digest, h.digest, h.basis.sourceSHA, a.Scope().EnvelopeSHA256, access}, nil
}

func (e *maintenanceCredentialEvidence) current() bool {
	return e != nil && maintenanceNonzeroHash(e.digest) && maintenanceJournalDigest(e.journal) == e.digest
}

func (e *maintenanceCredentialEvidence) admits(h *originalVMMaintenanceHistory, a control.DeploymentApproval, access hosttransport.Request, now time.Time) bool {
	if !e.current() || h == nil || e.reviewSHA != h.digest || e.sourceSHA != h.basis.sourceSHA || e.approvalSHA != a.Scope().EnvelopeSHA256 ||
		!originalMaintenanceAccessMatches(h.basis, access, now, 5*time.Minute) {
		return false
	}
	return access.User == e.access.User && access.ExpiresAt.Equal(e.access.ExpiresAt) &&
		bytes.Equal(access.Signer.PublicKey().Marshal(), e.access.Signer.PublicKey().Marshal()) &&
		bytes.Equal(access.HostKey.Marshal(), e.access.HostKey.Marshal())
}

func (s *maintenanceControllerSession) credentialEvidenceUnchanged() bool {
	if s == nil {
		return false
	}
	if s.preparationCredential != nil && !s.preparationCredential.current() {
		return false
	}
	return s.recoveryPhase == nil || s.recoveryPhase.credentialEvidence == nil || s.recoveryPhase.credentialEvidence.current()
}
