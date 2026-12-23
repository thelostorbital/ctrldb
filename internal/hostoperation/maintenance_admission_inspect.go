// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"net/http"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// MaintenanceAdmissionObservation is a short read-only confirmation of the
// original host, enrolled controller key and current owner lineage. It is not
// a stop permit and cannot be reused as a maintenance session.
type MaintenanceAdmissionObservation struct {
	Schema              string               `json:"schema"`
	RequestSHA256       string               `json:"requestSHA256"`
	AuthorizationSHA256 string               `json:"authorizationSHA256"`
	Control             hostlock.Target      `json:"control"`
	Resources           BootResourceIdentity `json:"resources"`
	LockGeneration      string               `json:"lockGeneration"`
	ObservedAt          time.Time            `json:"observedAt"`
	ValidUntil          time.Time            `json:"validUntil"`
}

// InspectEnrolledMaintenanceAdmission reads a signed request from a fixed
// authenticated host command. It checks original activation, native custody
// and a live cloud owner twice. It never creates a fence or mutates services.
func InspectEnrolledMaintenanceAdmission(ctx context.Context, root *os.Root, releaseKey []byte, version, pin string, envelope []byte) (MaintenanceAdmissionObservation, error) {
	fail := func() (MaintenanceAdmissionObservation, error) {
		return MaintenanceAdmissionObservation{}, ErrMaintenanceRequest
	}
	if ctx == nil || ctx.Err() != nil || root == nil {
		return fail()
	}
	request, err := VerifyMaintenanceEnvelope(root, pin, envelope, walltime.Now())
	if err != nil {
		return fail()
	}
	metadata, api := metadataClient(), escrowAPIClient()
	defer metadata.CloseIdleConnections()
	defer api.CloseIdleConnections()
	return inspectEnrolledMaintenanceAdmission(ctx, root, releaseKey, version, pin, request, metadata, api)
}

func inspectEnrolledMaintenanceAdmission(ctx context.Context, root *os.Root, releaseKey []byte, version, pin string, request ParsedMaintenanceRequest, metadata, api *http.Client) (MaintenanceAdmissionObservation, error) {
	fail := func() (MaintenanceAdmissionObservation, error) {
		return MaintenanceAdmissionObservation{}, ErrMaintenanceRequest
	}
	if ctx == nil || ctx.Err() != nil || root == nil || metadata == nil || api == nil || !request.fresh(walltime.Now()) || (request.review.Action != "stop" && request.review.Action != "restart") || !noMaintenanceFence(root) {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, request.request.ValidUntil)
	defer cancel()
	before, err := observeEnrolledMaintenanceRequest(ctx, root, request, pin, metadata, api)
	if err != nil {
		return fail()
	}
	proof, enrollment, activation, err := loadActivatedBoot(root, pin, walltime.Now())
	if err != nil || !request.matchesEnrollment(proof, enrollment) || currentBootAuthorized(root, activation, proof) != nil || root.Name() != proof.Configuration().StackDirectory {
		return fail()
	}
	native, err := proof.retainHost(ctx, root, releaseKey, version)
	if err != nil {
		return fail()
	}
	defer native.close()
	if native.revalidate(ctx) != nil || !noMaintenanceFence(root) {
		return fail()
	}
	after, err := observeEnrolledMaintenanceRequest(ctx, root, request, pin, metadata, api)
	now := walltime.Now()
	if err != nil || !after.fresh(proof.Configuration().Control, now) || !after.held.Continues(before.held, now) || (after.held.SHA256() == before.held.SHA256()) != (after.generation == before.generation) ||
		native.revalidate(ctx) != nil || revalidateBootEnrollment(root, enrollment) != nil || activation.revalidate(root) != nil || !noMaintenanceFence(root) {
		return fail()
	}
	until := after.validUntil
	for _, limit := range []time.Time{request.request.ValidUntil, now.Add(30 * time.Second)} {
		if limit.Before(until) {
			until = limit
		}
	}
	if !now.Before(until) {
		return fail()
	}
	c := proof.Configuration()
	return MaintenanceAdmissionObservation{"HostVMMaintenanceAdmissionObservationV1", request.SHA256(), proof.SHA256(), c.Control, c.Resources, after.generation, now, until}, nil
}
