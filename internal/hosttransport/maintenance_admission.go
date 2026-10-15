// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hosttransport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

var errMaintenanceAdmission = errors.New("original host maintenance admission unavailable; preserve ownership and investigate")

// MaintenanceAdmissionInspection is a short read-only host observation. The
// controller must retain the approved owner and independently verify current
// provider recovery and capacity before any later maintenance effect.
type MaintenanceAdmissionInspection struct {
	report                 hostoperation.MaintenanceAdmissionObservation
	observedAt, validUntil time.Time
}

func (v MaintenanceAdmissionInspection) JSON() []byte {
	raw, _ := json.Marshal(v.report)
	return raw
}
func (v MaintenanceAdmissionInspection) ObservedAt() time.Time { return v.observedAt }
func (v MaintenanceAdmissionInspection) ValidUntil() time.Time { return v.validUntil }
func (v MaintenanceAdmissionInspection) RequestSHA256() string { return v.report.RequestSHA256 }
func (v MaintenanceAdmissionInspection) Matches(grant *hostoperation.SignedBootAuthorization, requestSHA string, now time.Time) bool {
	if grant == nil || !digestPattern.MatchString(requestSHA) || now.IsZero() || now.Location() != time.UTC || now.Before(v.observedAt) || !now.Before(v.validUntil) {
		return false
	}
	c := grant.Configuration()
	return v.report.Schema == "HostVMMaintenanceAdmissionObservationV1" && v.report.RequestSHA256 == requestSHA && v.report.AuthorizationSHA256 == grant.SHA256() && v.report.Control == c.Control && v.report.Resources == c.Resources && validMaintenanceGeneration(v.report.LockGeneration) &&
		!v.report.ObservedAt.Before(v.observedAt) && !v.report.ObservedAt.After(now) && now.Before(v.report.ValidUntil) && !v.validUntil.After(v.report.ValidUntil) && !v.report.ValidUntil.After(v.report.ObservedAt.Add(30*time.Second))
}

// InspectMaintenanceAdmission sends one enrolled-key-signed request to a fixed
// SSH command on the original VM. The command writes no fence and accepts no
// service or cloud operation. conn is owned even when preflight fails.
func InspectMaintenanceAdmission(ctx context.Context, conn net.Conn, access Request, grant *hostoperation.SignedBootAuthorization, public ed25519.PublicKey, signed []byte) (MaintenanceAdmissionInspection, error) {
	fail := func() (MaintenanceAdmissionInspection, error) {
		return MaintenanceAdmissionInspection{}, errMaintenanceAdmission
	}
	if conn == nil {
		return fail()
	}
	defer func() { _ = conn.Close() }()
	started := time.Now().UTC()
	if ctx == nil || ctx.Err() != nil || grant == nil || len(public) != ed25519.PublicKeySize || len(signed) == 0 || len(signed) > hostoperation.MaxMaintenanceEnvelopeBytes || access.ControlRead == nil || access.SessionKeySHA256 != grant.SessionKeySHA256() || access.Stack != grant.Configuration().StackDirectory || access.ReleaseSHA256 != grant.Configuration().BundleSHA256 ||
		access.ExpiresAt.Location() != time.UTC || !started.Before(access.ExpiresAt) || access.ExpiresAt.Sub(started) > 5*time.Minute {
		return fail()
	}
	configuration := grant.Configuration()
	expected := ControlReadTarget{Control: configuration.Control, InstanceID: configuration.Resources.InstanceID, Instance: configuration.Resources.InstanceName, Zone: configuration.Resources.Zone, ServiceAccount: configuration.Resources.ServiceAccount}
	if *access.ControlRead != expected {
		return fail()
	}
	sum := sha256.Sum256(public)
	if hex.EncodeToString(sum[:]) != access.SessionKeySHA256 {
		return fail()
	}
	var envelope hostoperation.MaintenanceEnvelope
	if json.Unmarshal(signed, &envelope) != nil || envelope.Schema != "HostVMMaintenanceEnvelopeV1" || len(envelope.Signature) != ed25519.SignatureSize || !ed25519.Verify(public, hostoperation.MaintenanceSigningBytes(envelope.Request), envelope.Signature) {
		return fail()
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(signed, canonical) {
		return fail()
	}
	parsed, err := hostoperation.ParseMaintenanceRequest(envelope.Request, started)
	if err != nil {
		return fail()
	}
	var request hostoperation.MaintenanceRequest
	if json.Unmarshal(envelope.Request, &request) != nil {
		return fail()
	}
	review, err := vmmaintenance.Parse(request.Review)
	resources := configuration.Resources
	if err != nil || (review.Action != "stop" && review.Action != "restart") || review.Project != resources.Project || review.ProjectNumber != resources.ProjectNumber || review.Environment != configuration.Control.Environment || review.Zone != resources.Zone ||
		review.Instance.Name != resources.InstanceName || review.Instance.ID != resources.InstanceID || review.BootDisk.Name != resources.BootDisk.Name || review.BootDisk.ID != resources.BootDisk.ID || review.DataDisk.Name != resources.DataDisk.Name || review.DataDisk.ID != resources.DataDisk.ID ||
		review.DeviceName != resources.DataDisk.DeviceName || review.Stack != configuration.StackDirectory || review.MountPoint != configuration.DataMount || review.FilesystemUUID != configuration.FilesystemUUID {
		return fail()
	}
	until := started.Add(time.Minute)
	for _, bound := range []time.Time{access.ExpiresAt, request.ValidUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !started.Before(until) {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	command := "/usr/bin/sudo -n -- " + access.Stack + "/.release-" + access.ReleaseSHA256 + "/ctrldb-agent inspect-maintenance-admission --stack " + access.Stack + " --session-key-sha256 " + access.SessionKeySHA256
	session, err := openCommand(ctx, conn, access, command)
	if err != nil {
		return fail()
	}
	defer func() { _ = session.Close() }()
	written, err := io.Copy(session.input, bytes.NewReader(signed))
	if err != nil || written != int64(len(signed)) || session.input.Close() != nil {
		return fail()
	}
	raw, err := io.ReadAll(io.LimitReader(session, 8193))
	if err != nil || len(raw) > 8192 || session.Wait() != nil || ctx.Err() != nil {
		return fail()
	}
	var report hostoperation.MaintenanceAdmissionObservation
	if json.Unmarshal(raw, &report) != nil {
		return fail()
	}
	canonical, err = json.Marshal(report)
	now := time.Now().UTC()
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) || report.Schema != "HostVMMaintenanceAdmissionObservationV1" || report.RequestSHA256 != parsed.SHA256() || report.AuthorizationSHA256 != grant.SHA256() || report.Control != configuration.Control || report.Resources != configuration.Resources ||
		!validMaintenanceGeneration(report.LockGeneration) || report.ObservedAt.Location() != time.UTC || report.ValidUntil.Location() != time.UTC || report.ObservedAt.Before(started) || report.ObservedAt.After(now) || !now.Before(report.ValidUntil) || report.ValidUntil.After(report.ObservedAt.Add(30*time.Second)) || report.ValidUntil.After(request.ValidUntil) || !now.Before(until) {
		return fail()
	}
	if report.ValidUntil.Before(until) {
		until = report.ValidUntil
	}
	result := MaintenanceAdmissionInspection{report: report, observedAt: started, validUntil: until}
	if !result.Matches(grant, parsed.SHA256(), now) {
		return fail()
	}
	return result, nil
}

func validMaintenanceGeneration(value string) bool {
	n, err := strconv.ParseUint(value, 10, 64)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == value
}
