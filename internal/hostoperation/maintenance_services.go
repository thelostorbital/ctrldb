// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

// maintenanceServices retains original container creation/start evidence and
// reconstructs both immutable recipes from the signed enrollment. These files
// are historical identity inputs, never permission to signal either process.
type maintenanceServices struct {
	mongo, pbm  maintenanceService
	mongoRecipe hostdocker.MongoService
	pbmRecipe   hostdocker.PBMService
	files       map[string]enrollmentFileRecord
}

type maintenanceService struct {
	creation hostdocker.ServiceCreationReceipt
	started  hostdocker.ServiceStartReceipt
}

func loadMaintenanceServices(root *os.Root, proof *SignedBootAuthorization, enrollment map[string]enrollmentFileRecord, now time.Time) (maintenanceServices, error) {
	fail := func() (maintenanceServices, error) { return maintenanceServices{}, ErrMaintenanceRequest }
	if root == nil || proof == nil || len(enrollment) != 7 || now.IsZero() || now.Location() != time.UTC || revalidateBootEnrollment(root, enrollment) != nil {
		return fail()
	}
	verified, err := VerifyBootAuthorization(enrollment["controller-session.pub"].data, enrollment["host.boot.authorization.json"].data, enrollment["host.boot.authorization.sig"].data, now)
	if err != nil || verified.SHA256() != proof.SHA256() || verified.SessionKeySHA256() != proof.SessionKeySHA256() {
		return fail()
	}
	var claim record
	if !decodeAutomationRecord(enrollment[claimName].data, &claim) || claim.Schema != "HostOperationClaimV1" || maintenanceDigest(enrollment[claimName].data) != proof.grant.ClaimSHA256 ||
		claim.Request.OperationID != proof.grant.OperationID || claim.Request.BundleSHA256 != proof.Configuration().BundleSHA256 ||
		claim.CreatedAt.IsZero() || claim.CreatedAt.Location() != time.UTC || claim.CreatedAt.After(proof.grant.IssuedAt) || !validRequest(claim.Request, claim.CreatedAt) {
		return fail()
	}
	c := proof.Configuration()
	if claim.Request.ManifestSHA256 != c.ManifestSHA256 || claim.Request.EngineSHA256 != c.EngineSHA256 || claim.Request.FilesystemUUID != c.FilesystemUUID || claim.Request.ReplicaSet != c.ReplicaSet {
		return fail()
	}
	layout, err := hostlayout.New(c.StackDirectory, c.DataMount)
	if err != nil {
		return fail()
	}
	recipe := hostdocker.MongoServiceRequest{Layout: layout, ClaimSHA256: proof.grant.ClaimSHA256, BundleSHA256: c.BundleSHA256, OperationID: claim.Request.OperationID, ExpiresAt: claim.Request.ExpiresAt}
	mongo, err := hostdocker.RenderMongoService(recipe, claim.CreatedAt)
	if err != nil {
		return fail()
	}
	pbm, err := hostdocker.RenderPBMService(hostdocker.PBMServiceRequest(recipe), claim.CreatedAt)
	if err != nil {
		return fail()
	}
	out := maintenanceServices{mongoRecipe: mongo, pbmRecipe: pbm, files: map[string]enrollmentFileRecord{}}
	var mongoCreation struct {
		Schema      string                            `json:"schema"`
		ClaimSHA256 string                            `json:"claimSHA256"`
		Receipt     hostdocker.ServiceCreationReceipt `json:"receipt"`
	}
	if !out.read(root, "mongo.service.create.result.json", &mongoCreation) || mongoCreation.Schema != "HostMongoServiceCreationResultV1" || mongoCreation.ClaimSHA256 != proof.grant.ClaimSHA256 {
		return fail()
	}
	var mongoStarted struct {
		Schema      string                         `json:"schema"`
		ClaimSHA256 string                         `json:"claimSHA256"`
		Receipt     hostdocker.ServiceStartReceipt `json:"receipt"`
	}
	if !out.read(root, "mongo.service.start.result.json", &mongoStarted) || mongoStarted.Schema != "HostMongoServiceStartResultV1" || mongoStarted.ClaimSHA256 != proof.grant.ClaimSHA256 {
		return fail()
	}
	if !out.read(root, "pbm.service.create.result.json", &out.pbm.creation) || !out.read(root, "pbm.service.start.result.json", &out.pbm.started) {
		return fail()
	}
	out.mongo = maintenanceService{mongoCreation.Receipt, mongoStarted.Receipt}
	if !validMaintenanceService(out.mongo, "HostMongoServiceCreationV1", "HostMongoServiceStartV1", mongo.Name(), mongo.SHA256(), claim.CreatedAt, proof.grant.IssuedAt, now) ||
		!validMaintenanceService(out.pbm, "HostPBMServiceCreationV1", "HostPBMServiceStartV1", pbm.Name(), pbm.SHA256(), claim.CreatedAt, proof.grant.IssuedAt, now) ||
		out.mongo.creation.ContainerID == out.pbm.creation.ContainerID || out.mongo.creation.DaemonID != out.pbm.creation.DaemonID ||
		revalidateBootEnrollment(root, enrollment) != nil || out.revalidate(root) != nil {
		return fail()
	}
	return out, nil
}

func validMaintenanceService(s maintenanceService, createSchema, startSchema, name, digest string, claimedAt, activatedAt, now time.Time) bool {
	c, r := s.creation, s.started
	return c.Schema == createSchema && r.Schema == startSchema && c.ServiceSHA256 == digest && c.Name == name && hashPattern.MatchString(c.ContainerID) &&
		c.DaemonID != "" && len(c.DaemonID) <= 128 && c.Warnings == 0 && r.Creation == c && r.ProviderAcknowledged &&
		c.ObservedAt.Location() == time.UTC && !c.ObservedAt.Before(claimedAt) && !c.ObservedAt.After(activatedAt) && !c.ObservedAt.After(now) &&
		r.ProviderCreatedAt.Location() == time.UTC && !r.ProviderCreatedAt.Before(claimedAt) && !r.ProviderCreatedAt.After(c.ObservedAt) &&
		r.ObservedAt.Location() == time.UTC && !r.ObservedAt.Before(c.ObservedAt) && !r.ObservedAt.After(activatedAt) && !r.ObservedAt.After(now)
}

func (s *maintenanceServices) read(root *os.Root, name string, target any) bool {
	before, err := root.Lstat(name)
	if err != nil {
		return false
	}
	raw, err := readEnrollmentFile(root, name, 8192)
	after, statErr := root.Lstat(name)
	if err != nil || statErr != nil || !os.SameFile(before, after) || !decodeAutomationRecord(raw, target) {
		return false
	}
	s.files[name] = enrollmentFileRecord{raw, after}
	return true
}

func (s maintenanceServices) revalidate(root *os.Root) error {
	if root == nil || len(s.files) != 4 || s.mongoRecipe.SHA256() == "" || s.pbmRecipe.SHA256() == "" {
		return ErrMaintenanceRequest
	}
	for name, saved := range s.files {
		before, err := root.Lstat(name)
		if err != nil || !os.SameFile(before, saved.identity) {
			return ErrMaintenanceRequest
		}
		raw, err := readEnrollmentFile(root, name, int64(len(saved.data)))
		after, statErr := root.Lstat(name)
		if err != nil || statErr != nil || !os.SameFile(after, saved.identity) || !bytes.Equal(raw, saved.data) {
			return ErrMaintenanceRequest
		}
	}
	return nil
}
