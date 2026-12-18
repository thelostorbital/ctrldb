// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func hostInspectionReviewFixture(t *testing.T) HostInspectionReview {
	t.Helper()
	v := vmMaintenanceReviewFixture(t)
	p, err := Parse(v.ApplyPlan)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sourceConfiguration(p)
	if err != nil {
		t.Fatal(err)
	}
	return HostInspectionReview{Schema: "HostInspectionReviewV1", Purpose: "vm-maintenance-preview", AccessLevel: "os-admin-login", Account: v.Account, Project: v.Project, ProjectNumber: v.ProjectNumber, Environment: v.Environment, OperationID: v.OperationID, ApplyOperationID: v.ApplyOperationID, ApplyApprovalSHA256: v.ApplyApprovalSHA256, ApplyApprovedAt: v.ApplyApprovedAt, ApplyPlan: v.ApplyPlan, SourceSHA256: strings.Repeat("a", 64), EnrollmentSHA256: v.EnrollmentSHA256, SessionKeySHA256: strings.Repeat("b", 64), Zone: v.Zone, Instance: v.Instance, ServiceAccount: cfg.HostServiceAccount(), CredentialLifetimeSeconds: 300, CertificateIssuanceAcknowledged: true, CreatedAt: v.CreatedAt, ValidUntil: v.ValidUntil}
}

func TestHostInspectionReviewRequiresExactOriginalIdentityAndScope(t *testing.T) {
	original := hostInspectionReviewFixture(t)
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseHostInspectionReview(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.ValidAt(original.CreatedAt) || parsed.ValidAt(original.ValidUntil) || parsed.ValidAt(original.CreatedAt.Add(-time.Second)) {
		t.Fatal("lifetime")
	}
	hash, err := parsed.SHA256()
	if err != nil || len(hash) != 64 {
		t.Fatal("digest", err)
	}
	want := []string{"verify-original-host-and-ownership", "issue-temporary-oslogin-certificate", "inspect-original-host", "record-inspection-and-release"}
	if !slices.Equal(parsed.Steps(), want) {
		t.Fatal("scope")
	}
	steps := parsed.Steps()
	steps[0] = "stop-original-vm"
	if !slices.Equal(parsed.Steps(), want) {
		t.Fatal("mutable steps")
	}
	for name, mutate := range map[string]func(*HostInspectionReview){
		"schema":              func(r *HostInspectionReview) { r.Schema = "VMMaintenanceReviewV1" },
		"role":                func(r *HostInspectionReview) { r.AccessLevel = "unrestricted" },
		"purpose":             func(r *HostInspectionReview) { r.Purpose = "restart" },
		"account":             func(r *HostInspectionReview) { r.Account = "other@example.invalid" },
		"project":             func(r *HostInspectionReview) { r.Project = "other-project" },
		"number":              func(r *HostInspectionReview) { r.ProjectNumber = "00" },
		"environment":         func(r *HostInspectionReview) { r.Environment = "other" },
		"operation":           func(r *HostInspectionReview) { r.OperationID = r.ApplyOperationID },
		"apply operation":     func(r *HostInspectionReview) { r.ApplyOperationID = "bad" },
		"apply approval":      func(r *HostInspectionReview) { r.ApplyApprovalSHA256 = strings.Repeat("0", 64) },
		"source":              func(r *HostInspectionReview) { r.SourceSHA256 = "" },
		"enrollment":          func(r *HostInspectionReview) { r.EnrollmentSHA256 = strings.Repeat("0", 64) },
		"session":             func(r *HostInspectionReview) { r.SessionKeySHA256 = "bad" },
		"zone":                func(r *HostInspectionReview) { r.Zone = "other-zone" },
		"name":                func(r *HostInspectionReview) { r.Instance.Name = "other" },
		"id":                  func(r *HostInspectionReview) { r.Instance.ID = "001" },
		"zero id":             func(r *HostInspectionReview) { r.Instance.ID = "0" },
		"future instance":     func(r *HostInspectionReview) { r.Instance.CreatedAt = r.CreatedAt.Add(time.Second) },
		"old instance":        func(r *HostInspectionReview) { r.Instance.CreatedAt = r.ApplyApprovedAt.Add(-time.Second) },
		"account attachment":  func(r *HostInspectionReview) { r.ServiceAccount = "other@example.invalid" },
		"credential duration": func(r *HostInspectionReview) { r.CredentialLifetimeSeconds = 1800 },
		"zero duration":       func(r *HostInspectionReview) { r.CredentialLifetimeSeconds = 0 },
		"consent":             func(r *HostInspectionReview) { r.CertificateIssuanceAcknowledged = false },
		"expired window":      func(r *HostInspectionReview) { r.ValidUntil = r.CreatedAt },
		"long window": func(r *HostInspectionReview) {
			r.ValidUntil = r.CreatedAt.Add(HostInspectionReviewValidity + time.Second)
		},
		"before provisioning": func(r *HostInspectionReview) { r.CreatedAt = r.ApplyApprovedAt },
		"plan":                func(r *HostInspectionReview) { r.ApplyPlan = json.RawMessage(`{}`) },
	} {
		t.Run(name, func(t *testing.T) {
			r := original
			mutate(&r)
			body, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseHostInspectionReview(body); err == nil {
				t.Fatal("invalid review accepted")
			}
			if r.ValidAt(original.CreatedAt) || len(r.Steps()) != 0 {
				t.Fatal("invalid review remains usable")
			}
		})
	}
	for _, bad := range [][]byte{nil, append([]byte(" "), raw...), append(bytes.Clone(raw), byte(' ')), bytes.Replace(raw, []byte(`"purpose":`), []byte(`"unknown":true,"purpose":`), 1), bytes.Replace(raw, []byte(`"schema":"HostInspectionReviewV1"`), []byte(`"schema":"HostInspectionReviewV1","schema":"HostInspectionReviewV1"`), 1)} {
		if _, err := ParseHostInspectionReview(bad); err == nil {
			t.Fatal("ambiguous document accepted")
		}
	}
}

func TestHostInspectionPurposesHaveDistinctConsent(t *testing.T) {
	vm := hostInspectionReviewFixture(t)
	rotation := vm
	rotation.Purpose = HostInspectionApplicationRotationPurpose
	raw, err := json.Marshal(rotation)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseHostInspectionReview(raw)
	if err != nil || !parsed.ValidAt(vm.CreatedAt) {
		t.Fatal(err)
	}
	vmHash, _ := vm.SHA256()
	rotationHash, _ := rotation.SHA256()
	if vmHash == rotationHash || slices.Equal(vm.Steps(), rotation.Steps()) || rotation.Steps()[2] != "inspect-original-application-rotation" {
		t.Fatal("purposes share consent")
	}
	for _, purpose := range []string{"application-rotation", "application-rotation-execute", "inspect-all", ""} {
		rotation.Purpose = purpose
		if rotation.ValidAt(vm.CreatedAt) {
			t.Fatal("unsupported purpose", purpose)
		}
	}
}
