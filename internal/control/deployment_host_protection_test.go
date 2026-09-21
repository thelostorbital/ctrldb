// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

type protectionGateFixture struct {
	*hostAdmissionGate
	a                             *deploymentHostAdmission
	fault                         string
	issued, revalidated, verified int
}

func (g *protectionGateFixture) IssueHostProtection(_ context.Context, kind string, r hostoperation.Request, claim, container string, e OwnershipEvidence) ([]byte, error) {
	g.issued++
	if g.fault == "denied" {
		return nil, errors.New("protection unavailable")
	}
	now := g.a.clock().UTC()
	until := now.Add(20 * time.Second)
	if g.fault == "expired" {
		until = now.Add(-time.Second)
	}
	if g.fault == "foreign-claim" {
		claim = strings.Repeat("0", 64)
	}
	if e.SHA256() == "" {
		return nil, errors.New("no owner")
	}
	if kind == "escrow" {
		desired, err := host.RenderProvisionedEscrow(g.a.input.Configuration())
		if err != nil {
			return nil, err
		}
		return json.Marshal(hostoperation.EscrowProtectionPermit{Schema: "HostEscrowProtectionV1", ClaimSHA256: claim, ManifestSHA256: r.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), ProtectionSHA256: strings.Repeat("e", 64), ProjectNumber: "123456789", ObservedAt: now, ValidUntil: until})
	}
	desired, err := host.RenderProvisionedPBMStorage(g.a.input.Configuration())
	if err != nil {
		return nil, err
	}
	return json.Marshal(hostoperation.PBMStorageProtectionPermit{Schema: "HostPBMStorageProtectionV1", Request: hostoperation.PBMStorageProtectionRequest{ClaimSHA256: claim, ContainerID: container, Project: r.Project, Zone: r.Zone, InstanceID: r.InstanceID, ManifestSHA256: r.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), ExpiresAt: r.ExpiresAt}, ProtectionSHA256: strings.Repeat("e", 64), ObservedAt: now, ValidUntil: until})
}
func (g *protectionGateFixture) RevalidateHostProtection(_ context.Context, _ string, _ hostoperation.Request, e OwnershipEvidence, document []byte) error {
	g.revalidated++
	if e.SHA256() == "" || g.fault == "revoked" {
		return errors.New("revoked")
	}
	document[0] ^= 1
	return nil
}
func (g *protectionGateFixture) VerifyHostProtectionResult(_ context.Context, _ string, _ hostoperation.Request, e OwnershipEvidence, document, receipt []byte) error {
	g.verified++
	if e.SHA256() == "" || g.fault == "provider-failed" {
		return errors.New("independent provider verification failed")
	}
	document[0] ^= 1
	receipt[0] ^= 1
	return nil
}
func protectionAdmissionFixture(t *testing.T) (*deploymentHostAdmission, *protectionGateFixture) {
	t.Helper()
	a, _, base, clock := admittedDeployment(t)
	g := &protectionGateFixture{hostAdmissionGate: base, a: a}
	a.gate = g
	if err := a.ObserveHostFrame(context.Background(), milestoneFrame(t, "initialized", initializationReport(t, a, clock))); err != nil {
		t.Fatal(err)
	}
	if err := a.ObserveHostFrame(context.Background(), readyFrame(t, a.claim)); err != nil {
		t.Fatal(err)
	}
	return a, g
}
func protectionResultFixture(t *testing.T, a *deploymentHostAdmission, kind string, success bool) hostoperation.ControllerFrame {
	t.Helper()
	now := a.clock().UTC()
	var receipt any
	if kind == "escrow" {
		var p hostoperation.EscrowProtectionPermit
		if json.Unmarshal(a.protection.document, &p) != nil {
			t.Fatal("permit")
		}
		desired, err := host.RenderProvisionedEscrow(a.input.Configuration())
		if err != nil {
			t.Fatal(err)
		}
		r := hostoperation.EscrowWriteReceipt{Schema: "HostEscrowWriteV1", ClaimSHA256: a.claim, ConfigurationSHA256: desired.SHA256(), ProtectionSHA256: p.ProtectionSHA256, StartedAt: now, Versions: []hostoperation.EscrowVersionWrite{}, Complete: success}
		for _, target := range desired.Secrets() {
			parts := strings.Split(target.Name, "/")
			r.Versions = append(r.Versions, hostoperation.EscrowVersionWrite{Key: target.Key, Version: "projects/" + p.ProjectNumber + "/secrets/" + parts[3] + "/versions/1", SHA256: strings.Repeat("a", 64), AddedAt: now, Etag: `"etag"`})
			if !success {
				break
			}
		}
		receipt = r
	} else {
		var p hostoperation.PBMStorageProtectionPermit
		if json.Unmarshal(a.protection.document, &p) != nil {
			t.Fatal("permit")
		}
		epoch := hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}
		i := hostmongo.PBMStorageWriteIntent{ConfigID: strings.Repeat("1", 24), DocumentSHA256: strings.Repeat("a", 64), ManifestSHA256: p.Request.ManifestSHA256, ConfigurationSHA256: p.Request.ConfigurationSHA256, Epoch: epoch}
		o := hostmongo.PBMStorageSnapshot{ConfigID: i.ConfigID, DocumentSHA256: i.DocumentSHA256, ManifestSHA256: i.ManifestSHA256, ConfigurationSHA256: i.ConfigurationSHA256, Epoch: epoch, ClusterTime: epoch, ObservedAt: now}
		receipt = hostoperation.PBMStorageReceipt{Schema: "HostPBMStorageV1", ClaimSHA256: a.claim, ContainerID: a.container, ProtectionSHA256: p.ProtectionSHA256, Intent: i, Observed: o}
	}
	return milestoneFrame(t, "protection-result", struct {
		Schema    string `json:"schema"`
		Kind      string `json:"kind"`
		Receipt   any    `json:"receipt"`
		Succeeded bool   `json:"succeeded"`
		Terminal  bool   `json:"terminal"`
	}{"HostControllerProtectionResultV1", kind, receipt, success, false})
}
func TestDeploymentProtectionRecordsBothStagesWithoutRelease(t *testing.T) {
	a, g := protectionAdmissionFixture(t)
	for _, kind := range []string{"escrow", "storage"} {
		document, signature, err := a.IssueProtection(context.Background(), kind)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.BeforeProtection(context.Background(), kind, document, signature); err != nil {
			t.Fatal(err)
		}
		if err := a.ObserveHostFrame(context.Background(), protectionResultFixture(t, a, kind, true)); err != nil {
			t.Fatal(err)
		}
	}
	if a.protectionCompleted != 2 || g.issued != 2 || g.revalidated != 2 || g.verified != 2 || len(a.records) != 10 || a.lost {
		t.Fatal("missing ordered durable protection stages")
	}
	if _, _, err := a.IssueProtection(context.Background(), "storage"); err == nil {
		t.Fatal("completed command repeated")
	}
}
func TestDeploymentProtectionRefusesInvalidAuthorityAndPreservesFailure(t *testing.T) {
	for _, fault := range []string{"missing-gate", "denied", "expired", "foreign-claim", "wrong-order", "revoked", "signature", "partial", "provider-failed", "foreign-result", "duplicate-intent"} {
		t.Run(fault, func(t *testing.T) {
			a, g := protectionAdmissionFixture(t)
			g.fault = fault
			if fault == "missing-gate" {
				a.gate = g.hostAdmissionGate
			}
			kind := "escrow"
			if fault == "wrong-order" {
				kind = "storage"
			}
			document, signature, err := a.IssueProtection(context.Background(), kind)
			if fault == "missing-gate" || fault == "denied" || fault == "expired" || fault == "foreign-claim" || fault == "wrong-order" {
				if err == nil || document != nil || signature != nil || len(a.records) != 4 {
					t.Fatal("invalid issuance")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if fault == "signature" {
				signature[0] ^= 1
			}
			err = a.BeforeProtection(context.Background(), kind, document, signature)
			if fault == "revoked" || fault == "signature" {
				if err == nil || len(a.records) != 4 {
					t.Fatal("invalid dispatch")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if fault == "duplicate-intent" {
				if a.BeforeProtection(context.Background(), kind, document, signature) == nil || len(a.records) != 5 {
					t.Fatal("intent replay")
				}
				return
			}
			frame := protectionResultFixture(t, a, kind, fault != "partial")
			if fault == "foreign-result" {
				frame.Document = []byte(strings.Replace(string(frame.Document), a.claim, strings.Repeat("0", 64), 1))
			}
			if a.ObserveHostFrame(context.Background(), frame) == nil {
				t.Fatal("invalid result accepted")
			}
			expected := 6
			if fault == "foreign-result" {
				expected = 5
			}
			if len(a.records) != expected || a.protectionCompleted != 0 {
				t.Fatal("failure evidence or state wrong")
			}
			before := g.issued
			if _, _, err := a.IssueProtection(context.Background(), "escrow"); err == nil || g.issued != before {
				t.Fatal("failed issuer resumed")
			}
		})
	}
}
