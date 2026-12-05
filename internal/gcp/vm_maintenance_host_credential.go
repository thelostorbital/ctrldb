// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"sync"

	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

// maintenanceHostCredential supplies the original-host credential at most
// once, when an admission reaches its closing host read. The slow cost and
// recovery reads before it then no longer consume the credential's few
// minutes (live-timings restart 44e46f4a: about four minutes of admission
// reads outlived a credential issued before them). The session, restart and
// recovery that follow reuse that same credential and its evidence.
type maintenanceHostCredential struct {
	mu       sync.Mutex
	issue    func(context.Context) (hosttransport.Request, *maintenanceCredentialEvidence, error)
	issued   bool
	access   hosttransport.Request
	evidence *maintenanceCredentialEvidence
	// failure is the issue error, reported by the caller in place of the
	// generic admission refusal it caused.
	failure error
}

// issuedMaintenanceHostCredential holds a credential issued by the caller.
func issuedMaintenanceHostCredential(access hosttransport.Request) *maintenanceHostCredential {
	return &maintenanceHostCredential{issued: true, access: access}
}

// hostAccess issues the credential on its first call and returns that same
// credential afterwards; a failed issue is never retried.
func (m *maintenanceHostCredential) hostAccess(ctx context.Context) (hosttransport.Request, error) {
	if m == nil || ctx == nil {
		return hosttransport.Request{}, errVMMaintenanceSession
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.issued {
		if m.issue == nil {
			return hosttransport.Request{}, errVMMaintenanceSession
		}
		issue := m.issue
		m.issue = nil
		access, evidence, err := issue(ctx)
		if err != nil {
			m.failure = err
			return hosttransport.Request{}, err
		}
		m.issued, m.access, m.evidence = true, access, evidence
	}
	return m.access, nil
}

// current is the issued credential and its evidence (nil for a credential the
// caller issued), or false before issue.
func (m *maintenanceHostCredential) current() (hosttransport.Request, *maintenanceCredentialEvidence, bool) {
	if m == nil {
		return hosttransport.Request{}, nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.access, m.evidence, m.issued
}

// issueFailure is the error of a failed issue, or nil.
func (m *maintenanceHostCredential) issueFailure() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.failure
}
