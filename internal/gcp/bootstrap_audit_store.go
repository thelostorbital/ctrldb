// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
)

type BootstrapAuditStoreOptions struct {
	Envelope      control.BootstrapEnvelopeV2
	Configuration config.HarnessConfiguration
	Read          *ReadClient
	IAM           *IAMClient
	Storage       *StorageClient
}

// NewBootstrapAuditEvidenceStore composes the existing append-only store with
// renewable record authorization. It exposes no bucket or IAM mutation surface.
// Storage must be the same client that records the original audit insertion.
func NewBootstrapAuditEvidenceStore(options BootstrapAuditStoreOptions) (control.AuditEvidenceStore, error) {
	authority, err := newBootstrapRecordAuthority(options)
	if err != nil {
		return nil, err
	}
	port := &bootstrapAuditRecordPort{bootstrapRecordAuthority: authority}
	return control.NewPortAuditEvidenceStore(port, port.identity()), nil
}

type bootstrapAuditRecordPort struct{ *bootstrapRecordAuthority }

func (port *bootstrapAuditRecordPort) identity() control.BucketIdentity {
	return control.BucketIdentity{Name: port.envelope.AuditBucket, Project: port.envelope.Project, Location: port.envelope.AuditBucketLocation}
}

func (port *bootstrapAuditRecordPort) admits(identity control.BucketIdentity, name string) bool {
	if port == nil || identity != port.identity() || name == "" {
		return false
	}
	base := "operations/" + port.envelope.Environment + "/" + port.envelope.OperationID
	if strings.HasPrefix(name, base+"/") || name == base+".json" {
		return true
	}
	planName, err := control.PlanObjectName(port.envelope.Environment, port.envelope.PlanID)
	return err == nil && name == planName.String()
}

func (port *bootstrapAuditRecordPort) UploadCreateOnly(ctx context.Context, identity control.BucketIdentity, name control.AuditObjectName, content []byte) (control.ObjectDescriptor, error) {
	if !port.admits(identity, name.String()) {
		return control.ObjectDescriptor{}, bootstrapStoragePortError("audit record lineage")
	}
	session, err := port.sessionFor(ctx, "bootstrap-owner-election")
	if err != nil {
		return control.ObjectDescriptor{}, err
	}
	return session.UploadCreateOnly(ctx, identity, name, content)
}

func (port *bootstrapAuditRecordPort) ReadObject(ctx context.Context, identity control.BucketIdentity, name control.AuditObjectName) ([]byte, control.ObjectDescriptor, bool, error) {
	if !port.admits(identity, name.String()) {
		return nil, control.ObjectDescriptor{}, false, bootstrapStoragePortError("audit record lineage")
	}
	session, err := port.sessionFor(ctx, "bootstrap-owner-election")
	if err != nil {
		return nil, control.ObjectDescriptor{}, false, err
	}
	return session.ReadObject(ctx, identity, name)
}

func (port *bootstrapAuditRecordPort) ListAuditPrefix(ctx context.Context, identity control.BucketIdentity, prefix control.TypedAuditPrefix) ([]string, error) {
	if !port.admits(identity, prefix.String()) {
		return nil, bootstrapStoragePortError("audit record lineage")
	}
	session, err := port.sessionFor(ctx, "bootstrap-owner-election")
	if err != nil {
		return nil, err
	}
	return session.ListAuditPrefix(ctx, identity, prefix)
}

var _ control.AuditStoragePort = (*bootstrapAuditRecordPort)(nil)
