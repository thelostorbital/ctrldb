// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"

	"github.com/thelostorbital/ctrldb/internal/control"
)

type BootstrapControlStoreOptions = BootstrapAuditStoreOptions

// NewBootstrapControlStore binds generation-conditioned records to their
// original control bucket and the sealed plan. It exposes no delete operation.
func NewBootstrapControlStore(options BootstrapControlStoreOptions) (control.ControlStore, error) {
	authority, err := newBootstrapRecordAuthority(options)
	if err != nil {
		return nil, err
	}
	port := &bootstrapControlRecordPort{bootstrapRecordAuthority: authority}
	return control.NewPortControlStore(port, port.identity()), nil
}

type bootstrapControlRecordPort struct{ *bootstrapRecordAuthority }

func (port *bootstrapControlRecordPort) identity() control.BucketIdentity {
	c := port.target.Configuration
	return control.BucketIdentity{Name: c.ControlBucket(), Project: c.Project(), Location: c.Region()}
}

func (port *bootstrapControlRecordPort) step(identity control.BucketIdentity, name control.ControlObjectName, cas bool) (string, error) {
	invalid := bootstrapStoragePortError("control record lineage or operation")
	if port == nil || identity != port.identity() {
		return "", invalid
	}
	lock, _ := control.LockObjectName(port.envelope.Environment)
	adoption, _ := control.AdoptionObjectName(port.envelope.Environment)
	policy, _ := control.ApprovedPolicyObjectName(port.envelope.Environment)
	ceiling, _ := control.CostCeilingObjectName(port.envelope.Environment)
	switch name {
	case lock:
		if cas {
			return "k5-lock-continuity", nil
		}
		return "k2l-bootstrap-lock", nil
	case control.HarnessStateObjectName():
		return "k2h-lock-adoption", nil
	case adoption:
		if !cas {
			return "k2h-lock-adoption", nil
		}
	case policy, ceiling:
		if !cas {
			return "k4-seed-control", nil
		}
	}
	return "", invalid
}

func (port *bootstrapControlRecordPort) UploadControlCreateOnly(ctx context.Context, identity control.BucketIdentity, name control.ControlObjectName, content []byte) (control.ObjectDescriptor, error) {
	step, err := port.step(identity, name, false)
	if err != nil {
		return control.ObjectDescriptor{}, err
	}
	session, err := port.sessionFor(ctx, step)
	if err != nil {
		return control.ObjectDescriptor{}, err
	}
	return session.UploadControlCreateOnly(ctx, identity, name, content)
}

func (port *bootstrapControlRecordPort) UploadIfGenerationMatch(ctx context.Context, identity control.BucketIdentity, name control.ControlObjectName, expected control.Generation, content []byte) (control.ObjectDescriptor, error) {
	if expected == 0 {
		return control.ObjectDescriptor{}, bootstrapStoragePortError("control record expected generation")
	}
	step, err := port.step(identity, name, true)
	if err != nil {
		return control.ObjectDescriptor{}, err
	}
	session, err := port.sessionFor(ctx, step)
	if err != nil {
		return control.ObjectDescriptor{}, err
	}
	return session.UploadIfGenerationMatch(ctx, identity, name, expected, content)
}

func (port *bootstrapControlRecordPort) ReadControlObject(ctx context.Context, identity control.BucketIdentity, name control.ControlObjectName) ([]byte, control.ObjectDescriptor, bool, error) {
	step, err := port.step(identity, name, false)
	if err != nil {
		return nil, control.ObjectDescriptor{}, false, err
	}
	session, err := port.sessionFor(ctx, step)
	if err != nil {
		return nil, control.ObjectDescriptor{}, false, err
	}
	return session.ReadControlObject(ctx, identity, name)
}

var _ control.ControlStoragePort = (*bootstrapControlRecordPort)(nil)
