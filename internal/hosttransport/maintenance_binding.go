// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hosttransport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

type maintenanceRequestBinding struct {
	access  Request
	public  ed25519.PublicKey
	signed  []byte
	parsed  hostoperation.ParsedMaintenanceRequest
	request hostoperation.MaintenanceRequest
	review  vmmaintenance.Review
}

// Snapshot mutable wire inputs before verification or SSH dispatch. Original
// grant, control target and numeric resources must match even for a refresh.
func bindMaintenanceRequest(access Request, grant *hostoperation.SignedBootAuthorization, public ed25519.PublicKey, signed []byte, started time.Time, maximumLifetime time.Duration) (maintenanceRequestBinding, error) {
	if started.IsZero() || started.Location() != time.UTC || maximumLifetime <= 0 || maximumLifetime > vmmaintenance.MaxRestartDuration {
		return maintenanceRequestBinding{}, errMaintenanceAdmission
	}
	public, signed = bytes.Clone(public), bytes.Clone(signed)
	if access.ControlRead != nil {
		target := *access.ControlRead
		access.ControlRead = &target
	}
	if grant == nil || len(public) != ed25519.PublicKeySize || len(signed) == 0 || len(signed) > hostoperation.MaxMaintenanceEnvelopeBytes || access.ControlRead == nil || access.SessionKeySHA256 != grant.SessionKeySHA256() || access.Stack != grant.Configuration().StackDirectory || access.ReleaseSHA256 != grant.Configuration().BundleSHA256 ||
		access.ExpiresAt.Location() != time.UTC || !started.Before(access.ExpiresAt) || access.ExpiresAt.Sub(started) > maximumLifetime {
		return maintenanceRequestBinding{}, errMaintenanceAdmission
	}
	configuration := grant.Configuration()
	expected := ControlReadTarget{Control: configuration.Control, InstanceID: configuration.Resources.InstanceID, Instance: configuration.Resources.InstanceName, Zone: configuration.Resources.Zone, ServiceAccount: configuration.Resources.ServiceAccount}
	if *access.ControlRead != expected {
		return maintenanceRequestBinding{}, errMaintenanceAdmission
	}
	sum := sha256.Sum256(public)
	if hex.EncodeToString(sum[:]) != access.SessionKeySHA256 {
		return maintenanceRequestBinding{}, errMaintenanceAdmission
	}
	var envelope hostoperation.MaintenanceEnvelope
	if json.Unmarshal(signed, &envelope) != nil || envelope.Schema != "HostVMMaintenanceEnvelopeV1" || len(envelope.Signature) != ed25519.SignatureSize || !ed25519.Verify(public, hostoperation.MaintenanceSigningBytes(envelope.Request), envelope.Signature) {
		return maintenanceRequestBinding{}, errMaintenanceAdmission
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(signed, canonical) {
		return maintenanceRequestBinding{}, errMaintenanceAdmission
	}
	parsed, err := hostoperation.ParseMaintenanceRequest(envelope.Request, started)
	if err != nil {
		return maintenanceRequestBinding{}, errMaintenanceAdmission
	}
	var request hostoperation.MaintenanceRequest
	if json.Unmarshal(envelope.Request, &request) != nil {
		return maintenanceRequestBinding{}, errMaintenanceAdmission
	}
	review, err := vmmaintenance.Parse(request.Review)
	resources := configuration.Resources
	if err != nil || (review.Action != "stop" && review.Action != "restart") || review.Project != resources.Project || review.ProjectNumber != resources.ProjectNumber || review.Environment != configuration.Control.Environment || review.Zone != resources.Zone ||
		review.Instance.Name != resources.InstanceName || review.Instance.ID != resources.InstanceID || review.BootDisk.Name != resources.BootDisk.Name || review.BootDisk.ID != resources.BootDisk.ID || review.DataDisk.Name != resources.DataDisk.Name || review.DataDisk.ID != resources.DataDisk.ID ||
		review.DeviceName != resources.DataDisk.DeviceName || review.Stack != configuration.StackDirectory || review.MountPoint != configuration.DataMount || review.FilesystemUUID != configuration.FilesystemUUID {
		return maintenanceRequestBinding{}, errMaintenanceAdmission
	}

	return maintenanceRequestBinding{access, public, signed, parsed, request, review}, nil
}
