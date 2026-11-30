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

func TestEscrowHostAccessClosedMatrix(t *testing.T) {
	r, desired := escrowMetadataFixture(t)
	probes, err := escrowHostAccessProbes(desired, "123456789", r.Versions)
	if err != nil || len(probes) != 36 {
		t.Fatal("incomplete matrix", err)
	}
	grants := 0
	seen := map[string]bool{}
	for _, p := range probes {
		if p.Probe.Principal != desired.WriterServiceAccount() || seen[iamProbeKey(p.Probe)] {
			t.Fatal("foreign or duplicate tuple")
		}
		seen[iamProbeKey(p.Probe)] = true
		if p.Expectation == backupAccessGranted {
			grants++
			if p.Probe.Permission != "secretmanager.versions.add" {
				t.Fatal("excess grant")
			}
		}
		if strings.HasPrefix(p.Probe.Permission, "secretmanager.versions.") && p.Probe.Permission != "secretmanager.versions.add" {
			if p.Probe.ResourceType != "secretmanager.googleapis.com/SecretVersion" || !strings.HasSuffix(p.Probe.ResourceName, "/versions/2") {
				t.Fatal("version context lost")
			}
		}
	}
	if grants != 4 {
		t.Fatal("missing write proof")
	}
	for _, fault := range []string{"foreign", "duplicate", "alias", "hash"} {
		versions := append([]EscrowVersionClaim(nil), r.Versions...)
		switch fault {
		case "foreign":
			versions[0].Version = strings.ReplaceAll(versions[0].Version, "123456789", "987654321")
		case "duplicate":
			versions[1] = versions[0]
		case "alias":
			versions[0].Version = strings.TrimSuffix(versions[0].Version, "2") + "latest"
		case "hash":
			versions[0].HostReportedSHA256 = "invalid"
		}
		if _, err := escrowHostAccessProbes(desired, "123456789", versions); err == nil {
			t.Fatal("invalid receipt accepted", fault)
		}
	}
}

func TestEscrowHostAccessConnectedEvaluation(t *testing.T) {
	for _, fault := range []string{"none", "unexpected-access", "unknown", "version-drift", "canceled"} {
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
				scriptResponseSequence(t, sdk, "secrets_describe_"+name, raw, raw)
				raw = string(escrowTestJSON(t, escrowPolicyFixture(IAMCustomRoleName("example-project", desired.RoleID()), desired.WriterServiceAccount())))
				scriptResponseSequence(t, sdk, "secrets_get-iam-policy_"+name, raw, raw)
				versions := escrowVersionListFixture(t, r.Versions[i])
				first := string(escrowTestJSON(t, versions))
				if fault == "version-drift" && i == 0 {
					versions[0]["etag"] = `"changed"`
				}
				last := string(escrowTestJSON(t, versions))
				scriptResponseSequence(t, sdk, "secrets_versions_list_"+name, first, first, last, last)
			}
			raw := string(escrowTestJSON(t, escrowRoleFixture(t)))
			scriptResponseSequence(t, sdk, "iam_roles_describe_"+desired.RoleID(), raw, raw, raw)
			sinks, err := c.ObserveEscrowSinks(context.Background(), "operator@example.invalid", r.Configuration, identities)
			if err != nil {
				t.Fatal(err)
			}
			direct, err := c.ObserveEscrowResourceIAM(context.Background(), "operator@example.invalid", r.Configuration, sinks)
			if err != nil {
				t.Fatal(err)
			}
			probes, err := escrowHostAccessProbes(desired, "123456789", r.Versions)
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
				if p.Probe.Permission == "secretmanager.versions.access" {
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
			got, err := c.ObserveEscrowHostAccess(ctx, "operator@example.invalid", r, direct)
			if fault == "none" {
				if err != nil || got.SHA256() == "" || !strings.Contains(string(got.JSON()), `"MutationAuthorized":false`) {
					t.Fatal("valid evaluation refused or overstated", err)
				}
			} else if err == nil || got.SHA256() != "" {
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
			// Exactly one Troubleshooter request per IAM-context probe; identity
			// reads use the official client and are not fixture programs.
			if fault == "none" && strings.Count(delta, "sdk-context") != len(probes) {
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
