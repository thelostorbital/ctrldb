// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEscrowWriteAccessConnectedEvaluation(t *testing.T) {
	for _, fault := range []string{"none", "denied-add", "unexpected-access", "unknown", "sink-drift", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			r, desired := escrowMetadataFixture(t)
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			identities := []EscrowSinkIdentity{}
			for i, target := range desired.Secrets() {
				name := strings.TrimPrefix(target.Name, "projects/example-project/secrets/")
				id := EscrowSinkIdentity{target.Key, target.Name, fixedClock().Add(-time.Minute)}
				identities = append(identities, id)
				raw := string(escrowTestJSON(t, escrowSinkFixture(id)))
				last := raw
				if fault == "sink-drift" && i == 0 {
					wire := escrowSinkFixture(id)
					wire["etag"] = `"changed"`
					last = string(escrowTestJSON(t, wire))
				}
				scriptResponseSequence(t, sdk, "secrets_describe_"+name, raw, raw, last, last)
				raw = string(escrowTestJSON(t, escrowPolicyFixture(IAMCustomRoleName("example-project", desired.RoleID()), desired.WriterServiceAccount())))
				scriptResponseSequence(t, sdk, "secrets_get-iam-policy_"+name, raw, raw, raw, raw)

			}
			raw := string(escrowTestJSON(t, escrowRoleFixture(t)))
			scriptResponseSequence(t, sdk, "iam_roles_describe_"+desired.RoleID(), raw, raw, raw, raw, raw, raw)
			sinks, err := c.ObserveEscrowSinks(context.Background(), "operator@example.invalid", r.Configuration, identities)
			if err != nil {
				t.Fatal(err)
			}
			direct, err := c.ObserveEscrowResourceIAM(context.Background(), "operator@example.invalid", r.Configuration, sinks)
			if err != nil {
				t.Fatal(err)
			}
			probes, err := escrowWriteAccessProbes(desired, "123456789")
			if err != nil {
				t.Fatal(err)
			}
			responses := []backupAccessSDKFixture{}
			common := commandContext{account: "operator@example.invalid", project: "example-project", projectNumber: "123456789"}
			for _, p := range probes {
				response := backupAccessWire("CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED")
				if p.Expectation == backupAccessGranted {
					response = backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED")
				}
				if fault == "denied-add" && p.Probe.Permission == "secretmanager.versions.add" {
					response = backupAccessWire("CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED")
				}
				if p.Probe.Permission == "secretmanager.secrets.delete" {
					switch fault {
					case "unexpected-access":
						response = backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED")
					case "unknown":
						response = backupAccessWire("CANNOT_ACCESS", "UNKNOWN_INFO", "NOT_DENIED")
					}
				}
				responses = append(responses, backupAccessSDKRow(t, common, p.Probe, response))
			}
			installBackupAccessSDK(t, c, sdk, responses)
			before, err := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, err := c.observeEscrowWriteAccess(ctx, "operator@example.invalid", r.Configuration, identities, sinks, direct)
			if fault == "none" {
				if err != nil || got.digest == "" || !strings.Contains(string(got.data), `"MutationAuthorized":false`) {
					t.Fatal("valid evaluation refused or overstated", err)
				}
			} else if err == nil || got.digest != "" {
				t.Fatal("bad evaluation accepted")
			}
			after, err := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if err != nil {
				t.Fatal(err)
			}
			delta := string(after[len(before):])
			if fault == "canceled" && delta != "" {
				t.Fatal("canceled evaluation dispatched")
			}
			// 20 IAM-context probes plus the three identity snapshots of the
			// evaluation, the sink re-read and the resource IAM re-read, which
			// this fixture's interpreter answers itself.
			if fault == "none" && strings.Count(delta, "sdk-context") != 23 {
				t.Fatal("incomplete matrix dispatched", strings.Count(delta, "sdk-context"))
			}
			for _, verb := range []string{"versions access", "versions add", "versions destroy", "set-iam-policy"} {
				if strings.Contains(delta, verb) {
					t.Fatal("permission evaluation mutated or read payload")
				}
			}
		})
	}
}

func TestEscrowWriteAccessTargetsOnlyOriginalSecretParents(t *testing.T) {
	_, desired := escrowMetadataFixture(t)
	probes, err := escrowWriteAccessProbes(desired, "123456789")
	if err != nil || len(probes) != 20 {
		t.Fatal("incomplete parent matrix", err)
	}
	expected := map[string]bool{"secretmanager.versions.add": true, "secretmanager.secrets.delete": true, "secretmanager.secrets.update": true, "secretmanager.secrets.setIamPolicy": true, "secretmanager.secrets.rotate": true}
	seen := map[string]bool{}
	grants := 0
	for _, probe := range probes {
		p := probe.Probe
		key := iamProbeKey(p)
		if seen[key] || !expected[p.Permission] || p.Principal != desired.WriterServiceAccount() || p.ResourceType != "secretmanager.googleapis.com/Secret" || p.FullResourceName != "//secretmanager.googleapis.com/"+p.ResourceName || strings.Contains(p.ResourceName, "/versions/") {
			t.Fatal("incorrect tuple", p)
		}
		seen[key] = true
		matched := false
		for _, target := range desired.Secrets() {
			if p.ResourceName == strings.Replace(target.Name, "projects/example-project/", "projects/123456789/", 1) && p.StepID == target.Key {
				matched = true
			}
		}
		if !matched {
			t.Fatal("foreign secret")
		}
		if probe.Expectation == backupAccessGranted {
			grants++
			if p.Permission != "secretmanager.versions.add" {
				t.Fatal("excess grant")
			}
		} else if p.Permission == "secretmanager.versions.add" {
			t.Fatal("missing write grant")
		}
	}
	if grants != 4 {
		t.Fatal("missing write proofs")
	}
}
