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
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

func signedMaintenanceTransportFixture(t *testing.T, grant *hostoperation.SignedBootAuthorization, key ed25519.PrivateKey, action ...string) []byte {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	reviewRaw, err := os.ReadFile("../control/testdata/vm-maintenance-review.json")
	if err != nil {
		t.Fatal(err)
	}
	review, err := vmmaintenance.Parse(reviewRaw)
	if err != nil {
		t.Fatal(err)
	}
	c := grant.Configuration()
	r := c.Resources
	review.Project, review.ProjectNumber, review.Environment = r.Project, r.ProjectNumber, c.Control.Environment
	review.Zone, review.Instance.Name, review.Instance.ID = r.Zone, r.InstanceName, r.InstanceID
	review.BootDisk.Name, review.BootDisk.ID = r.BootDisk.Name, r.BootDisk.ID
	review.DataDisk.Name, review.DataDisk.ID = r.DataDisk.Name, r.DataDisk.ID
	review.DeviceName, review.Stack, review.MountPoint, review.FilesystemUUID = r.DataDisk.DeviceName, c.StackDirectory, c.DataMount, c.FilesystemUUID
	review.CreatedAt, review.ValidUntil = now.Add(-time.Second), now.Add(10*time.Minute)
	if len(action) == 1 {
		review.Action = action[0]
	}
	reviewRaw, err = json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(reviewRaw)
	digest := hex.EncodeToString(sum[:])
	acquired := now.Add(-time.Second)
	lease, approved := acquired.Add(5*time.Minute), review.ValidUntil
	approval := strings.Repeat("d", 64)
	lock := []byte(fmt.Sprintf(`{"schema":"ctrldb.ctrlboard.dev/lock/v2","project":"%s","environment":"%s","state":"held","workflowId":"WF-VM-MAINTENANCE-01","operationId":"%s","planId":"plan-%s","planV1Hash":"%s","planDocumentSha256":"%s","contractHash":"%s","envelopeSha256":"%s","envelopeBindingSha256":"%s","acquisitionId":"%s","holder":{"account":"%s","workstationId":"ws-22222222222222222222222222222222","hostname":"example-workstation","pid":123,"sessionId":"33333333333333333333333333333333"},"acquiredAt":"%s","heartbeatAt":"%s","leaseUntil":"%s","authorizationValidUntil":"%s","excludesHostAutomations":true,"readers":[],"client":{"schema":"ctrldb.ctrlboard.dev/lock-client/v1","heartbeatSequence":1},"cliVersion":"v0.0.0-test","recordSha256":""}`,
		r.Project, review.Environment, review.OperationID, digest[:16], strings.Repeat("a", 64), digest, strings.Repeat("c", 64), approval, strings.Repeat("e", 64), strings.Repeat("1", 32), review.Account,
		acquired.Format(time.RFC3339Nano), acquired.Format(time.RFC3339Nano), lease.Format(time.RFC3339Nano), approved.Format(time.RFC3339Nano)))
	lockSum := sha256.Sum256(lock)
	lock = bytes.Replace(lock, []byte(`"recordSha256":""`), []byte(`"recordSha256":"`+hex.EncodeToString(lockSum[:])+`"`), 1)
	held, err := hostlock.ParseHeld(lock, r.Project, review.Environment, now)
	if err != nil {
		t.Fatal(err)
	}
	request := hostoperation.MaintenanceRequest{Schema: "HostVMMaintenanceRequestV1", Review: reviewRaw, ApprovalSHA256: approval, AcquisitionSHA256: held.AcquisitionSHA256(), Lock: lock, LockGeneration: "999", IssuedAt: now, ValidUntil: now.Add(30 * time.Second)}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hostoperation.ParseMaintenanceRequest(raw, now); err != nil {
		t.Fatal("invalid signed request fixture", err)
	}
	envelope := hostoperation.MaintenanceEnvelope{Schema: "HostVMMaintenanceEnvelopeV1", Request: raw, Signature: ed25519.Sign(key, hostoperation.MaintenanceSigningBytes(raw))}
	result, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestMaintenanceAdmissionTransportUsesFixedCommandAndChecksOriginalReply(t *testing.T) {
	grant, pin, key := quiescenceGrantFixture(t)
	signed := signedMaintenanceTransportFixture(t, grant, key)
	var envelope hostoperation.MaintenanceEnvelope
	if err := json.Unmarshal(signed, &envelope); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(envelope.Request)
	for _, fault := range []string{"", "wrong request", "wrong grant", "wrong instance", "wrong generation", "expired", "future", "long validity", "unknown", "failed exit", "foreign signature", "foreign control target"} {
		t.Run(fault, func(t *testing.T) {
			conn, access, payload, commands := bootstrapSSH(t, grant.Configuration().BundleSHA256, "maintenance", func(string) ([]byte, uint32) {
				now := time.Now().UTC()
				c := grant.Configuration()
				report := hostoperation.MaintenanceAdmissionObservation{Schema: "HostVMMaintenanceAdmissionObservationV1", RequestSHA256: hex.EncodeToString(want[:]), AuthorizationSHA256: grant.SHA256(), Control: c.Control, Resources: c.Resources, LockGeneration: "999", ObservedAt: now, ValidUntil: now.Add(10 * time.Second)}
				switch fault {
				case "wrong request":
					report.RequestSHA256 = strings.Repeat("f", 64)
				case "wrong grant":
					report.AuthorizationSHA256 = strings.Repeat("f", 64)
				case "wrong instance":
					report.Resources.InstanceID = "999"
				case "wrong generation":
					report.LockGeneration = "0999"
				case "expired":
					report.ValidUntil = now.Add(-time.Second)
				case "future":
					report.ObservedAt = now.Add(time.Minute)
				case "long validity":
					report.ValidUntil = now.Add(time.Minute)
				}
				raw, _ := json.Marshal(report)
				if fault == "unknown" {
					raw = append([]byte(`{"unknown":true,`), raw[1:]...)
				}
				code := uint32(0)
				if fault == "failed exit" {
					code = 1
				}
				return append(raw, '\n'), code
			})
			access.SSH.SessionKeySHA256 = pin
			c := grant.Configuration()
			access.SSH.ControlRead = &ControlReadTarget{Control: c.Control, InstanceID: c.Resources.InstanceID, Instance: c.Resources.InstanceName, Zone: c.Resources.Zone, ServiceAccount: c.Resources.ServiceAccount}
			wire := bytes.Clone(signed)
			preflight := false
			switch fault {
			case "foreign signature":
				var changed hostoperation.MaintenanceEnvelope
				_ = json.Unmarshal(wire, &changed)
				changed.Signature[0] ^= 1
				wire, _ = json.Marshal(changed)
				preflight = true
			case "foreign control target":
				access.SSH.ControlRead.InstanceID = "999"
				preflight = true
			}
			result, err := InspectMaintenanceAdmission(context.Background(), conn, access.SSH, grant, key.Public().(ed25519.PublicKey), wire)
			if (err == nil) != (fault == "") {
				t.Fatal("maintenance admission outcome", err)
			}
			if err != nil && result != (MaintenanceAdmissionInspection{}) {
				t.Fatal("failed inspection retained evidence")
			}
			if preflight {
				return
			}
			if sent := <-payload; !bytes.Equal(sent, wire) {
				t.Fatal("signed request changed in transit")
			}
			command := <-commands
			expected := "/ctrldb-agent inspect-maintenance-admission --stack " + access.SSH.Stack + " --session-key-sha256 " + pin
			if !strings.HasSuffix(command, expected) || !strings.Contains(command, "/ctrldb-agent control-read --target ") {
				// The permission preamble is base64 encoded; suffix is fixed.
				t.Fatal("unexpected remote command")
			}
			if fault == "" && (result.RequestSHA256() != hex.EncodeToString(want[:]) || !result.Matches(grant, hex.EncodeToString(want[:]), time.Now().UTC()) || result.Matches(grant, hex.EncodeToString(want[:]), result.ValidUntil()) || result.Matches(grant, strings.Repeat("f", 64), time.Now().UTC())) {
				t.Fatal("successful reply not pinned")
			}
		})
	}
}
