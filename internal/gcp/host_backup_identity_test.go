// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func hostBackupFixture(t *testing.T) (*ReadClient, string, HostDiskTarget, IAMServiceAccountObservation, string) {
	t.Helper()
	client, sdk, target := hostDiskReadFixture(t)
	_, raw, _, _ := hostDiskFixture(t)
	writer := IAMServiceAccountObservation{Email: "example-host@example-project.iam.gserviceaccount.com", Name: "projects/example-project/serviceAccounts/example-host@example-project.iam.gserviceaccount.com", ProjectID: target.Project, UniqueID: "123456789012345678901", Etag: "fictional-etag"}
	var instance map[string]any
	if err := json.Unmarshal([]byte(raw), &instance); err != nil {
		t.Fatal(err)
	}
	instance["serviceAccounts"] = []any{map[string]any{"email": writer.Email, "scopes": []string{"https://www.googleapis.com/auth/cloud-platform"}}}
	encoded, err := json.Marshal(instance)
	if err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, "compute_instances_describe_1001", string(encoded), 0)
	sa, err := json.Marshal(writer)
	if err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, "iam_service-accounts_describe_"+writer.UniqueID, string(sa), 0)
	return client, sdk, target, writer, string(encoded)
}

func TestHostBackupIdentityBindsOriginalSAAndScope(t *testing.T) {
	client, sdk, target, writer, _ := hostBackupFixture(t)
	proof, err := client.ObserveHostBackupIdentity(context.Background(), target, writer)
	if err != nil {
		t.Fatal(err)
	}
	request := hostoperation.Request{Project: target.Project, Zone: target.Zone, InstanceID: target.Instance.ID, BootDevice: target.Boot.Device, DataDevice: target.Data.Device, ExpiresAt: fixedClock().Add(time.Hour)}
	if !proof.MatchesHost(request, writer, fixedClock()) || len(proof.SHA256()) != 64 || proof.ObservedAt() != fixedClock() {
		t.Fatal("lost binding")
	}
	if proof.MatchesHost(request, writer, proof.ValidUntil()) {
		t.Fatal("expired evidence accepted")
	}
	foreign := writer
	foreign.UniqueID = "123456789012345678902"
	if proof.MatchesHost(request, foreign, fixedClock()) || (HostBackupIdentity{}).MatchesHost(request, writer, fixedClock()) {
		t.Fatal("foreign identity evidence accepted")
	}
	reads := providerReads(t, sdk)
	if len(reads) != 4 {
		t.Fatal("missing repeated reads", reads)
	}
	for _, cmd := range reads {
		if !strings.Contains(cmd, "--account="+target.Account) || !strings.Contains(cmd, "--project="+target.Project) {
			t.Fatal("ambient identity used", cmd)
		}
		if strings.Contains(cmd, "iam service-accounts describe") && !strings.Contains(cmd, "describe "+writer.UniqueID+" ") {
			t.Fatal("SA read used replaceable email", cmd)
		}
		if strings.Contains(cmd, "compute instances describe") && (!strings.Contains(cmd, "describe 1001 ") || !strings.Contains(cmd, "serviceAccounts(email,scopes)")) {
			t.Fatal("instance identity or projection changed", cmd)
		}
	}
}

func TestHostBackupIdentityRejectsScopeAndSAReplacement(t *testing.T) {
	for _, fault := range []string{"scope", "account", "missing", "replacement", "disabled", "etag", "drift", "unknown", "case"} {
		t.Run(fault, func(t *testing.T) {
			client, sdk, target, writer, raw := hostBackupFixture(t)
			changed := writer
			switch fault {
			case "scope":
				raw = strings.Replace(raw, "https://www.googleapis.com/auth/cloud-platform", "https://www.googleapis.com/auth/devstorage.read_only", 1)
			case "account":
				raw = strings.Replace(raw, writer.Email, "foreign-host@example-project.iam.gserviceaccount.com", 1)
			case "missing":
				raw = strings.Replace(raw, `"serviceAccounts":`, `"missing":`, 1)
			case "replacement":
				changed.UniqueID = "123456789012345678902"
			case "disabled":
				changed.Disabled = true
			case "etag":
				changed.Etag = "changed-etag"
			case "drift":
				scriptResponseSequence(t, sdk, "compute_instances_describe_1001", raw, strings.Replace(raw, `"status":"RUNNING"`, `"status":"STOPPING"`, 1))
			case "unknown":
				raw = strings.Replace(raw, `"email":`, `"extra":true,"email":`, 1)
			case "case":
				raw = strings.Replace(raw, `"scopes":`, `"Scopes":`, 1)
			}
			if fault == "unknown" {
				// The instance read's field mask makes the provider omit fields
				// outside the projection, so an unknown attachment field can
				// only reach the strict parser, which must refuse it.
				if _, err := parseHostBackupIdentity([]byte(strings.Replace(raw, `"extra":true,`, "", 1)), target, writer); err != nil {
					t.Fatal("fixture attachment refused", err)
				}
				if _, err := parseHostBackupIdentity([]byte(raw), target, writer); err == nil {
					t.Fatal("unknown attachment field accepted")
				}
				return
			}
			if fault != "drift" {
				scriptResponse(t, sdk, "compute_instances_describe_1001", raw, 0)
			}
			encoded, err := json.Marshal(changed)
			if err != nil {
				t.Fatal(err)
			}
			scriptResponse(t, sdk, "iam_service-accounts_describe_"+writer.UniqueID, string(encoded), 0)
			proof, err := client.ObserveHostBackupIdentity(context.Background(), target, writer)
			if err == nil || proof != (HostBackupIdentity{}) {
				t.Fatal("incomplete or foreign host identity accepted")
			}
		})
	}
}
