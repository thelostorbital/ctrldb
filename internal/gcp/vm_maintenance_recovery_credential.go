// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import "time"

// Credential issuance is reserved once, even if preparation or signing fails.
// Its own create-only namespace keeps both preparation and recovery evidence.
func (p *maintenanceRecoveryPhase) prepareCredential() (*vmMaintenanceCredentialJournal, error) {
	if p == nil || p.parent == nil {
		return nil, errOSLoginCertificate
	}
	s := p.parent
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() (*vmMaintenanceCredentialJournal, error) { s.failed = true; return nil, errOSLoginCertificate }
	if p.credentialPrepared || !p.currentLocked() {
		return fail()
	}
	p.credentialPrepared = true
	at := s.clock().UTC()
	until := maintenanceEarliestDeadline(at, at.Add(5*time.Minute), p.until, s.approval.ValidUntil())
	if until.IsZero() {
		return fail()
	}
	j, err := prepareVMMaintenanceCredentialJournalForPhase(s.journal.directory, s.history, s.approval, at, until, p)
	if err != nil || !p.currentLocked() {
		return fail()
	}
	p.credential = j
	return j, nil
}

func (j *vmMaintenanceCredentialJournal) custodyCurrent() bool {
	if j == nil {
		return false
	}
	if j.phase == nil {
		return true
	}
	p := j.phase
	if p.parent == nil {
		return false
	}
	p.parent.mu.Lock()
	defer p.parent.mu.Unlock()
	return p.currentLocked() && p.credentialPrepared && p.credential == j &&
		j.history == p.parent.history && j.approval.Scope() == p.parent.approval.Scope() && !j.until.After(p.until)
}

func (p *maintenanceRecoveryPhase) refuseCredential() {
	if p == nil || p.parent == nil {
		return
	}
	p.parent.mu.Lock()
	p.parent.failed = true
	p.parent.mu.Unlock()
}

func (p *maintenanceRecoveryPhase) issueCredential(c *ReadClient) (vmMaintenanceCredential, error) {
	if p == nil || p.parent == nil {
		return vmMaintenanceCredential{}, errOSLoginCertificate
	}
	j, err := p.prepareCredential()
	if err != nil {
		return vmMaintenanceCredential{}, err
	}
	credential, err := c.issueVMMaintenanceCredential(p.parent.ctx, j, p.owner)
	if err != nil || !credential.matches(p.parent.history, p.parent.approval, p.parent.clock().UTC()) {
		p.refuseCredential()
		return vmMaintenanceCredential{}, errOSLoginCertificate
	}
	evidence, err := freezeMaintenanceCredential(credential, p.parent.history, p.parent.approval, p.parent.clock().UTC())
	if err != nil {
		p.refuseCredential()
		return vmMaintenanceCredential{}, err
	}
	p.parent.mu.Lock()
	defer p.parent.mu.Unlock()
	if !p.currentLocked() {
		p.parent.failed = true
		return vmMaintenanceCredential{}, errOSLoginCertificate
	}
	p.credentialEvidence = evidence
	return credential, nil
}
