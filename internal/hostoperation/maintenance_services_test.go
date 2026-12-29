// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

func maintenanceServicesFixture(t *testing.T, fault string) (*os.Root, *SignedBootAuthorization, map[string]enrollmentFileRecord) {
	t.Helper()
	root, pin, at, _ := enrolledBootFixture(t)
	proof, enrolled, err := loadEnrolledBoot(root, pin, at)
	if err != nil {
		t.Fatal(err)
	}
	var claim record
	if !decodeAutomationRecord(enrolled[claimName].data, &claim) {
		t.Fatal("original claim")
	}
	c := proof.Configuration()
	layout, err := hostlayout.New(c.StackDirectory, c.DataMount)
	if err != nil {
		t.Fatal(err)
	}
	recipe := hostdocker.MongoServiceRequest{Layout: layout, ClaimSHA256: proof.grant.ClaimSHA256, BundleSHA256: c.BundleSHA256, OperationID: claim.Request.OperationID, ExpiresAt: claim.Request.ExpiresAt}
	mongo, err := hostdocker.RenderMongoService(recipe, claim.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	pbm, err := hostdocker.RenderPBMService(hostdocker.PBMServiceRequest(recipe), claim.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	created := claim.CreatedAt
	mc := hostdocker.ServiceCreationReceipt{Schema: "HostMongoServiceCreationV1", DaemonID: "fictional-daemon", ContainerID: strings.Repeat("a", 64), ServiceSHA256: mongo.SHA256(), Name: mongo.Name(), ObservedAt: created}
	pc := hostdocker.ServiceCreationReceipt{Schema: "HostPBMServiceCreationV1", DaemonID: mc.DaemonID, ContainerID: strings.Repeat("b", 64), ServiceSHA256: pbm.SHA256(), Name: pbm.Name(), ObservedAt: created}
	ms := hostdocker.ServiceStartReceipt{Schema: "HostMongoServiceStartV1", Creation: mc, ProviderCreatedAt: created, ObservedAt: created, ProviderAcknowledged: true}
	ps := hostdocker.ServiceStartReceipt{Schema: "HostPBMServiceStartV1", Creation: pc, ProviderCreatedAt: created, ObservedAt: created, ProviderAcknowledged: true}
	switch fault {
	case "mongo-digest":
		mc.ServiceSHA256 = strings.Repeat("0", 64)
	case "pbm-foreign-id":
		pc.ContainerID = mc.ContainerID
	case "pbm-foreign-daemon":
		pc.DaemonID = "another-daemon"
	case "mongo-start":
		ms.ProviderAcknowledged = false
	case "pbm-start":
		ps.ProviderCreatedAt = created.Add(-time.Second)
	case "future":
		pc.ObservedAt = time.Now().UTC().Add(time.Minute)
	}
	ms.Creation, ps.Creation = mc, pc
	if fault == "future" {
		ps.ProviderCreatedAt, ps.ObservedAt = pc.ObservedAt, pc.ObservedAt
	}
	for name, value := range map[string]any{
		"mongo.service.create.result.json": struct {
			Schema      string                            `json:"schema"`
			ClaimSHA256 string                            `json:"claimSHA256"`
			Receipt     hostdocker.ServiceCreationReceipt `json:"receipt"`
		}{"HostMongoServiceCreationResultV1", proof.grant.ClaimSHA256, mc},
		"mongo.service.start.result.json": struct {
			Schema      string                         `json:"schema"`
			ClaimSHA256 string                         `json:"claimSHA256"`
			Receipt     hostdocker.ServiceStartReceipt `json:"receipt"`
		}{"HostMongoServiceStartResultV1", proof.grant.ClaimSHA256, ms},
		"pbm.service.create.result.json": pc,
		"pbm.service.start.result.json":  ps,
	} {
		if err := writeStageRecord(root, name, value); err != nil {
			t.Fatal(err)
		}
	}
	return root, proof, enrolled
}

func TestMaintenanceServicesRequireOriginalRecipesAndBothStarts(t *testing.T) {
	for _, fault := range []string{"none", "mongo-digest", "pbm-foreign-id", "pbm-foreign-daemon", "mongo-start", "pbm-start", "future"} {
		t.Run(fault, func(t *testing.T) {
			root, proof, enrolled := maintenanceServicesFixture(t, fault)
			services, err := loadMaintenanceServices(root, proof, enrolled, time.Now().UTC())
			if fault != "none" {
				if err == nil || services.files != nil {
					t.Fatal("foreign or incomplete original service accepted")
				}
				return
			}
			if err != nil || services.revalidate(root) != nil || services.mongo.creation.ContainerID == services.pbm.creation.ContainerID {
				t.Fatal("original service evidence unavailable", err)
			}
			if err := root.Rename("pbm.service.start.result.json", "pbm.service.start.saved"); err != nil {
				t.Fatal(err)
			}
			if err := root.WriteFile("pbm.service.start.result.json", services.files["pbm.service.start.result.json"].data, 0600); err != nil || services.revalidate(root) == nil {
				t.Fatal("same-byte replacement adopted", err)
			}
		})
	}
}

func TestMaintenanceServicesRejectMissingAndChangedEnrolledFiles(t *testing.T) {
	for _, fault := range []string{"missing", "modified", "enrollment-changed"} {
		t.Run(fault, func(t *testing.T) {
			root, proof, enrolled := maintenanceServicesFixture(t, "none")
			switch fault {
			case "missing":
				if err := root.Remove("mongo.service.create.result.json"); err != nil {
					t.Fatal(err)
				}
			case "modified":
				if err := root.WriteFile("pbm.service.create.result.json", []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "enrollment-changed":
				if err := root.WriteFile(claimName, []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if source, err := loadMaintenanceServices(root, proof, enrolled, time.Now().UTC()); err == nil || source.files != nil {
				t.Fatal("missing or changed enrolled file accepted")
			}
		})
	}
}
