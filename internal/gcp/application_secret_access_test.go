// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func TestApplicationSecretAccessClosedMatrix(t *testing.T) {
	r, desired, profile, _, _, _ := applicationSecretFixture(t)
	for _, count := range []int{1, 2} {
		if count == 2 {
			r.EnabledVersions = append(r.EnabledVersions, EscrowVersionClaim{r.Original.Key, strings.TrimSuffix(r.LatestVersion, "2") + "1", strings.Repeat("b", 64)})
		}
		probes, err := applicationSecretAccessProbes(r, "123456789", fixedClock())
		if err != nil || len(probes) != (1+len(profile.Readers))*(5+4*count) {
			t.Fatal("incomplete matrix", err)
		}
		seen := map[string]bool{}
		grants := 0
		for _, p := range probes {
			key := iamProbeKey(p.Probe)
			if seen[key] || !(sdkIAMContextTarget{Account: "operator@example.invalid", Project: desired.Project(), ProjectNumber: "123456789", Probe: p.Probe}).valid() {
				t.Fatal("duplicate or invalid tuple")
			}
			seen[key] = true
			writer := p.Probe.Principal == desired.Writer()
			wantGrant := writer && p.Probe.Permission == "secretmanager.versions.add" || !writer && p.Probe.Permission == "secretmanager.versions.access"
			if (p.Expectation == backupAccessGranted) != wantGrant {
				t.Fatal("incorrect grant", p)
			}
			if wantGrant {
				grants++
			}
			if strings.HasPrefix(p.Probe.Permission, "secretmanager.versions.") && p.Probe.Permission != "secretmanager.versions.add" {
				if p.Probe.ResourceType != "secretmanager.googleapis.com/SecretVersion" || !strings.Contains(p.Probe.ResourceName, "projects/123456789/secrets/") || strings.HasSuffix(p.Probe.ResourceName, "/latest") {
					t.Fatal("missing exact version context")
				}
			}
		}
		if grants != 1+len(profile.Readers)*count {
			t.Fatal("missing allowed tuple")
		}
	}
	for _, fault := range []string{"project", "duplicate-alias", "latest", "profile"} {
		bad := r
		bad.EnabledVersions = append([]EscrowVersionClaim(nil), r.EnabledVersions...)
		switch fault {
		case "project":
			bad.EnabledVersions[0].Version = strings.ReplaceAll(bad.EnabledVersions[0].Version, "123456789", "987654321")
		case "duplicate-alias":
			bad.EnabledVersions[1].Version = strings.ReplaceAll(bad.EnabledVersions[0].Version, "123456789", "example-project")
		case "latest":
			bad.LatestVersion = strings.TrimSuffix(bad.LatestVersion, "2") + "latest"
		case "profile":
			bad.Profile = "foreign"
		}
		if _, err := applicationSecretAccessProbes(bad, "123456789", fixedClock()); err == nil {
			t.Fatal("bad target accepted", fault)
		}
	}
}

func TestApplicationSecretAccessConnectedEvaluation(t *testing.T) {
	for _, fault := range []string{"none", "handover", "host-read", "reader-write", "reader-denied", "unknown", "wrong-tuple", "version-drift", "policy-drift", "permission", "expired", "rollback", "nested-rollback", "canceled", "bad-profile"} {
		t.Run(fault, func(t *testing.T) {
			r, desired, _, meta, policy, versions := applicationSecretFixture(t)
			if fault == "handover" {
				versions[0]["state"] = "ENABLED"
				r.EnabledVersions = append(r.EnabledVersions, EscrowVersionClaim{r.Original.Key, versions[0]["name"].(string), strings.Repeat("b", 64)})
			}
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			c.reuseIdentities()
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			id := strings.TrimPrefix(r.Original.Name, "projects/example-project/secrets/")
			metadata := string(escrowTestJSON(t, meta))
			pol := string(escrowTestJSON(t, policy))
			list := string(escrowTestJSON(t, versions))
			latest := string(escrowTestJSON(t, versions[1]))
			role := string(escrowTestJSON(t, escrowRoleFixture(t)))
			lastList, lastPolicy := list, pol
			if fault == "version-drift" {
				lastList = strings.Replace(list, "older-etag", "changed-etag", 1)
			}
			if fault == "policy-drift" {
				lastPolicy = strings.Replace(pol, "c3ludGhldGlj", "Y2hhbmdlZA==", 1)
			}
			scriptResponseSequence(t, sdk, "secrets_describe_"+id, metadata, metadata, metadata, metadata)
			scriptResponseSequence(t, sdk, "secrets_get-iam-policy_"+id, pol, pol, lastPolicy, lastPolicy)
			scriptResponseSequence(t, sdk, "secrets_versions_list_"+id, list, list, lastList, lastList)
			scriptResponseSequence(t, sdk, "secrets_versions_describe_latest", latest, latest, latest, latest)
			scriptResponseSequence(t, sdk, "iam_roles_describe_"+desired.RoleID(), role, role, role, role, role, role)
			if fault == "permission" {
				scriptResponse(t, sdk, "secrets_versions_list_"+id+".1", "", 1)
			}
			probes, err := applicationSecretAccessProbes(r, "123456789", fixedClock())
			if err != nil {
				t.Fatal(err)
			}
			common := commandContext{account: "operator@example.invalid", project: "example-project", projectNumber: "123456789"}
			var rows []backupAccessSDKFixture
			for _, p := range probes {
				response := backupAccessWire("CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED")
				if p.Expectation == backupAccessGranted {
					response = backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED")
				}
				if fault == "host-read" && p.Probe.Principal == desired.Writer() && p.Probe.Permission == "secretmanager.versions.access" || fault == "reader-write" && p.Probe.Principal != desired.Writer() && p.Probe.Permission == "secretmanager.versions.add" {
					response = backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED")
				}
				if p.Probe.Principal != desired.Writer() && p.Probe.Permission == "secretmanager.versions.access" {
					if fault == "reader-denied" {
						response = backupAccessWire("CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED")
					}
					if fault == "unknown" {
						response = backupAccessWire("CANNOT_ACCESS", "UNKNOWN_INFO", "NOT_DENIED")
					}
				}
				row := backupAccessSDKRow(t, common, p.Probe, response)
				if fault == "wrong-tuple" {
					row.Response = strings.ReplaceAll(row.Response, "/versions/2", "/versions/3")
				}
				rows = append(rows, row)
			}
			installBackupAccessSDK(t, c, sdk, rows)
			if fault == "expired" || fault == "rollback" {
				c.clock = func() time.Time {
					log, _ := os.ReadFile(filepath.Join(sdk, "commands.log"))
					if strings.Count(string(log), "sdk-context") >= 3 {
						if fault == "expired" {
							return fixedClock().Add(time.Minute)
						}
						return fixedClock().Add(-time.Second)
					}
					return fixedClock()
				}
			}
			if fault == "bad-profile" {
				r.Profile = "foreign"
			}
			if fault == "nested-rollback" {
				calls := 0
				c.clock = func() time.Time {
					log, _ := os.ReadFile(filepath.Join(sdk, "commands.log"))
					if strings.Count(string(log), "sdk-context") >= 6 {
						calls++
						// Last IAM sample is +10s, then the second metadata
						// observation starts at +5s and later catches up.
						if calls == 2 {
							return fixedClock().Add(5 * time.Second)
						}
						return fixedClock().Add(10 * time.Second)
					}
					return fixedClock()
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, err := c.ObserveApplicationSecretAccess(ctx, "operator@example.invalid", r)
			success := fault == "none" || fault == "handover"
			if (err == nil) != success {
				t.Fatal("access decision", err)
			}
			log := strings.Join(commandLog(t, sdk), "\n")
			if success {
				if !got.FreshAt(fixedClock()) || got.FreshAt(got.validUntil) || got.SHA256() != backupHash(got.JSON()) {
					t.Fatal("invalid receipt lifetime or digest")
				}
				review := hostoperation.ApplicationRotationReview{Schema: "ApplicationRotationReviewV1", Account: common.account, Environment: r.Configuration.Environment(), Profile: r.Profile, Secret: r.Original.Name, SecretMetadataSHA256: got.metadata.StateSHA256(), CreatedAt: fixedClock(), ValidUntil: fixedClock().Add(20 * time.Minute), Observation: hostoperation.ApplicationUsersObservation{ConfigurationSHA256: desired.SHA256(), Resources: hostoperation.BootResourceIdentity{Project: desired.Project(), ProjectNumber: common.projectNumber}}}
				if !got.MatchesRotationReview(review, fixedClock()) {
					t.Fatal("matching review refused")
				}
				review.SecretMetadataSHA256 = strings.Repeat("f", 64)
				if got.MatchesRotationReview(review, fixedClock()) {
					t.Fatal("changed review accepted")
				}
				var wire struct {
					Probes                                                                   []backupAccessProbe
					Decisions                                                                []backupAccessDecision
					MutationAuthorized, AllPrincipalsExcluded, PrincipalIncarnationsVerified bool
				}
				if json.Unmarshal(got.JSON(), &wire) != nil || len(wire.Probes) != len(probes) || len(wire.Decisions) != len(probes) || wire.MutationAuthorized || wire.AllPrincipalsExcluded || wire.PrincipalIncarnationsVerified {
					t.Fatal("incomplete or overstated evidence")
				}
				// Two passes of the whole matrix, one Troubleshooter request per
				// probe, each batch of at most 16 opened by a fresh identity read.
				if strings.Count(log, "sdk-context") != 2*len(probes) || strings.Count(log, "secrets versions list ") != 4 || strings.Count(log, "iam roles describe ") != 6 || !applicationAccessBatchesBracketed(log) {
					t.Fatal("missing fresh read brackets", log)
				}
				copy := got.JSON()
				copy[0] = '!'
				if !got.FreshAt(fixedClock()) {
					t.Fatal("returned bytes alias receipt")
				}
			} else if got.SHA256() != "" {
				t.Fatal("failure returned evidence")
			}
			if (fault == "canceled" || fault == "bad-profile") && log != "" {
				t.Fatal("invalid request reached provider")
			}
			// Expiry or clock regression stops after the first matrix batch.
			if (fault == "expired" || fault == "rollback") && (strings.Count(log, "sdk-context") != min(16, len(probes)) || strings.Count(log, "secrets versions list ") != 2) {
				t.Fatal("expired or regressed evaluation continued provider reads", log)
			}
			for _, verb := range []string{"versions access ", "versions add ", "versions disable ", "versions destroy ", "set-iam-policy "} {
				if strings.Contains(log, verb) {
					t.Fatal("permission check read payload or mutated")
				}
			}
		})
	}
}

// applicationAccessBatchesBracketed reports whether every batch of
// Troubleshooter requests (at most 16) directly follows an identity read.
func applicationAccessBatchesBracketed(log string) bool {
	run, previous := 0, ""
	for _, line := range strings.Split(log, "\n") {
		if line != "sdk-context" {
			run, previous = 0, line
			continue
		}
		if run == 0 && !strings.HasPrefix(previous, "projects describe ") {
			return false
		}
		if run++; run > 16 {
			return false
		}
	}
	return true
}
