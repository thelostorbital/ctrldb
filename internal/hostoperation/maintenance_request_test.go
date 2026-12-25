// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

func maintenanceRequestFixture(t *testing.T, review vmmaintenance.Review, at time.Time) MaintenanceRequest {
	t.Helper()
	reviewRaw, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	digest := maintenanceDigest(reviewRaw)
	raw := maintenanceHeldFixture(at, at, 1, strings.Repeat("3", 32))
	replace := func(name string, value string) {
		encoded, _ := json.Marshal(value)
		pattern := regexp.MustCompile(`"` + name + `":"[^"]*"`)
		raw = pattern.ReplaceAll(raw, append([]byte(`"`+name+`":`), encoded...))
	}
	for name, value := range map[string]string{"project": review.Project, "environment": review.Environment, "workflowId": "WF-VM-MAINTENANCE-01", "operationId": review.OperationID, "account": review.Account, "planId": "plan-" + digest[:16], "planDocumentSha256": digest, "authorizationValidUntil": review.ValidUntil.Format(time.RFC3339Nano), "recordSha256": ""} {
		replace(name, value)
	}
	replace("recordSha256", maintenanceDigest(raw))
	held, err := hostlock.ParseHeld(raw, review.Project, review.Environment, at)
	if err != nil {
		t.Fatal(err)
	}
	return MaintenanceRequest{Schema: "HostVMMaintenanceRequestV1", Review: reviewRaw, ApprovalSHA256: strings.Repeat("d", 64), AcquisitionSHA256: held.AcquisitionSHA256(), Lock: raw, LockGeneration: "999", IssuedAt: at, ValidUntil: at.Add(time.Minute)}
}
func maintenanceWireFixture(t *testing.T) vmmaintenance.Review {
	t.Helper()
	raw, err := os.ReadFile("../control/testdata/vm-maintenance-review.json")
	if err != nil {
		t.Fatal(err)
	}
	review, err := vmmaintenance.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return review
}
func marshalMaintenance(t *testing.T, r MaintenanceRequest) []byte {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestMaintenanceRequestBindsReviewAndFreshAcquisition(t *testing.T) {
	review := maintenanceWireFixture(t)
	at := review.CreatedAt.Add(time.Second)
	request := maintenanceRequestFixture(t, review, at)
	raw := marshalMaintenance(t, request)
	parsed, err := ParseMaintenanceRequest(raw, at)
	if err != nil || parsed.SHA256() != maintenanceDigest(raw) || !parsed.fresh(at) {
		t.Fatal("valid request", err)
	}
	raw[0] = '!'
	request.Lock[0] = '!'
	request.Review[0] = '!'
	if !parsed.fresh(at) || parsed.review.Action != "stop" {
		t.Fatal("caller alias")
	}
	for _, now := range []time.Time{time.Time{}, at.Add(-time.Nanosecond), parsed.request.ValidUntil} {
		if _, err := ParseMaintenanceRequest(marshalMaintenance(t, parsed.request), now); err == nil {
			t.Fatal("expired request")
		}
	}
	if (ParsedMaintenanceRequest{}).fresh(at) {
		t.Fatal("zero request usable")
	}
	for _, action := range []string{"stop", "restart", "start"} {
		review.Action = action
		if action == "start" {
			review.InstanceStatus = "TERMINATED"
			review.PreviousKind = "vm-stop"
			review.PreviousOperationID = "op-ffffffffffffffff"
		}
		r := maintenanceRequestFixture(t, review, at)
		if _, err := ParseMaintenanceRequest(marshalMaintenance(t, r), at); err != nil {
			t.Fatal(action, err)
		}
	}
}
func TestMaintenanceRequestRejectsTamperingAndNoncanonicalInput(t *testing.T) {
	review := maintenanceWireFixture(t)
	at := review.CreatedAt.Add(time.Second)
	for _, field := range []string{"service", "resource"} {
		draft := review
		if field == "service" {
			draft.ServiceEvidenceSHA256 = strings.Repeat("0", 64)
		} else {
			draft.ResourceObservationSHA256 = strings.Repeat("0", 64)
		}
		if got, err := ParseMaintenanceRequest(marshalMaintenance(t, maintenanceRequestFixture(t, draft, at)), at); err != ErrMaintenanceRequest || got.SHA256() != "" {
			t.Fatal("unobserved preview hash admitted", field, err)
		}
	}
	for _, fault := range []string{"schema", "lock after issuance", "approval", "acquisition", "generation", "future", "expired", "too long", "unknown review", "changed review", "lock", "empty review"} {
		t.Run(fault, func(t *testing.T) {
			r := maintenanceRequestFixture(t, review, at)
			switch fault {
			case "lock after issuance":
				r.IssuedAt = at.Add(-time.Second)
			case "schema":
				r.Schema = "future"
			case "approval":
				r.ApprovalSHA256 = strings.Repeat("f", 64)
			case "acquisition":
				r.AcquisitionSHA256 = strings.Repeat("f", 64)
			case "generation":
				r.LockGeneration = "0999"
			case "future":
				r.IssuedAt = at.Add(time.Second)
			case "expired":
				r.ValidUntil = at
			case "too long":
				r.ValidUntil = at.Add(MaintenanceRequestLifetime + time.Second)
			case "unknown review":
				r.Review = append([]byte(`{"unknown":true,`), r.Review[1:]...)
			case "changed review":
				r.Review = bytes.Replace(r.Review, []byte(`"action":"stop"`), []byte(`"action":"restart"`), 1)
			case "lock":
				r.Lock = bytes.Replace(r.Lock, []byte(`"heartbeatSequence":1`), []byte(`"heartbeatSequence":2`), 1)
			case "empty review":
				r.Review = []byte(`{}`)
			}
			if got, err := ParseMaintenanceRequest(marshalMaintenance(t, r), at); err != ErrMaintenanceRequest || got.SHA256() != "" {
				t.Fatal("tampered request accepted", err)
			}
		})
	}
	raw := marshalMaintenance(t, maintenanceRequestFixture(t, review, at))
	for _, bad := range [][]byte{nil, append([]byte(`{"extra":true,`), raw[1:]...), append([]byte(`{"schema":"HostVMMaintenanceRequestV1",`), raw[1:]...), append(bytes.Clone(raw), '\n'), append(bytes.Clone(raw), []byte("{}")...), bytes.Repeat([]byte("x"), vmmaintenance.MaxReviewBytes+(128<<10)+1)} {
		if got, err := ParseMaintenanceRequest(bad, at); err == nil || got.SHA256() != "" {
			t.Fatal("ambiguous request accepted")
		}
	}
}

func TestMaintenanceRequestMatchesOriginalEnrolledResourcesOnly(t *testing.T) {
	root, originalProof, at := activationHistoryFixture(t)
	pin := originalProof.SessionKeySHA256()
	proof, records, err := loadEnrolledBoot(root, pin, at)
	if err != nil {
		t.Fatal(err)
	}
	c := proof.Configuration()
	review := maintenanceWireFixture(t)
	review.CreatedAt = at
	review.ValidUntil = at.Add(20 * time.Minute)
	review.ApplyOperationID = proof.grant.OperationID
	review.OperationID = "op-aaaaaaaaaaaaaaaa"
	review.PreviousOperationID = review.ApplyOperationID
	review.Project = c.Resources.Project
	review.ProjectNumber = c.Resources.ProjectNumber
	review.Environment = c.Control.Environment
	review.Zone = c.Resources.Zone
	review.Instance.Name = c.Resources.InstanceName
	review.Instance.ID = c.Resources.InstanceID
	review.BootDisk.Name = c.Resources.BootDisk.Name
	review.BootDisk.ID = c.Resources.BootDisk.ID
	review.DataDisk.Name = c.Resources.DataDisk.Name
	review.DataDisk.ID = c.Resources.DataDisk.ID
	review.DeviceName = c.Resources.DataDisk.DeviceName
	review.Stack = c.StackDirectory
	review.MountPoint = c.DataMount
	review.FilesystemUUID = c.FilesystemUUID
	review.EnrollmentSHA256 = maintenanceDigest(records["controller-enrollment.result.json"].data)
	var enrollment SessionEnrollmentReceipt
	_ = json.Unmarshal(records["controller-enrollment.result.json"].data, &enrollment)
	input, err := ParseRunnerInput(records["operation-input.json"].data, enrollment.RecordedAt)
	if err != nil {
		t.Fatal(err)
	}
	review.MachineType = input.configuration.MachineType()
	var manifest struct {
		Spec struct {
			PBM struct {
				PITR struct {
					Enabled bool `json:"enabled"`
				} `json:"pitr"`
			} `json:"pbm"`
		} `json:"spec"`
	}
	_ = json.Unmarshal(input.input.Manifest, &manifest)
	review.PITREnabled = manifest.Spec.PBM.PITR.Enabled
	review.PITRGapAcknowledged = review.PITREnabled
	for _, fault := range []string{"none", "enrollment", "instance", "boot disk", "data disk", "project number", "filesystem", "device", "machine", "stack", "mount", "PITR", "apply operation", "activation"} {
		t.Run(fault, func(t *testing.T) {
			v := review
			switch fault {
			case "enrollment":
				v.EnrollmentSHA256 = strings.Repeat("f", 64)
			case "instance":
				v.Instance.ID = "9999999"
			case "boot disk":
				v.BootDisk.ID = "9999999"
			case "data disk":
				v.DataDisk.ID = "9999999"
			case "project number":
				v.ProjectNumber = "9999999"
			case "filesystem":
				v.FilesystemUUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
			case "device":
				v.DeviceName = "other-data"
			case "machine":
				v.MachineType = "e2-standard-4"
			case "stack":
				v.Stack = "/opt/other"
			case "mount":
				v.MountPoint = "/mnt/other"
			case "PITR":
				v.PITREnabled = !v.PITREnabled
				v.PITRGapAcknowledged = v.PITREnabled
			case "activation":
				if err := root.Remove("activation.automation.04.json"); err != nil {
					t.Fatal(err)
				}
			case "apply operation":
				v.ApplyOperationID = "op-ffffffffffffffff"
			}
			r, err := ParseMaintenanceRequest(marshalMaintenance(t, maintenanceRequestFixture(t, v, at)), at)
			if err != nil {
				t.Fatal(err)
			}
			if r.matchesEnrollment(proof, records) != (fault == "none" || fault == "activation") {
				t.Fatal("wrong enrollment binding")
			}

			if fault == "none" {
				for _, providerFault := range []string{"", "denied", "bucket replacement", "generation changes", "wrong checksum", "canceled during"} {
					ctx, cancel := context.WithCancel(context.Background())
					_, _, metadata, api, _ := automationLockContentForTargetFixture(t, providerFault, cancel, r.request.Lock, c.Control, c.Resources)
					o, err := observeEnrolledMaintenanceRequest(ctx, root, r, pin, metadata, api)
					cancel()
					if providerFault == "" {
						if err != nil || !o.fresh(c.Control, time.Now().UTC()) || o.validUntil.After(r.request.ValidUntil) {
							t.Fatal("enrolled request read refused", err)
						}
					} else if err != ErrMaintenanceRequest || o.generation != "" {
						t.Fatal("uncertain provider accepted", providerFault, err)
					}
				}
			}
			if fault != "none" {
				_, _, metadata, api, calls := automationLockContentForTargetFixture(t, "", nil, r.request.Lock, c.Control, c.Resources)
				o, err := observeEnrolledMaintenanceRequest(context.Background(), root, r, pin, metadata, api)
				if err != ErrMaintenanceRequest || o.generation != "" || *calls != 0 {
					t.Fatal("unbound request reached provider", err)
				}
			}
		})
	}
}
