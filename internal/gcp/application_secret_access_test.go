// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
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
	for _, fault := range []string{"none", "handover", "policy-proof", "handover-policy-proof", "host-read", "reader-write", "reader-denied", "unknown", "unknown-negative", "wrong-tuple", "version-drift", "policy-drift", "inherited-policy-drift", "inherited-role-drift", "inherited-role-permission-drift", "inherited-ancestry-drift", "permission", "expired", "rollback", "nested-rollback", "canceled", "bad-profile"} {
		t.Run(fault, func(t *testing.T) {
			r, desired, _, meta, policy, versions := applicationSecretFixture(t)
			if fault == "handover" || fault == "handover-policy-proof" {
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
			// State before (two rounds), the two allow snapshots, state after.
			scriptResponseSequence(t, sdk, "secrets_get-iam-policy_"+id, pol, pol, pol, pol, lastPolicy, lastPolicy)
			scriptResponseSequence(t, sdk, "secrets_versions_list_"+id, list, list, lastList, lastList)
			scriptResponseSequence(t, sdk, "secrets_versions_describe_latest", latest, latest, latest, latest)
			scriptResponseSequence(t, sdk, "iam_roles_describe_"+desired.RoleID(), role, role, role, role, role, role, role, role)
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
			reduced := fault == "policy-proof" || fault == "handover-policy-proof" || fault == "unknown-negative"
			allow := applicationAllowAccessFixtures(t, pol, role, probes, reduced)
			snapshot := applicationAllowAccessSnapshot(t, allow)
			var needed []backupAccessSDKFixture
			for i, probe := range probes {
				if probe.Expectation == backupAccessNoGrant && snapshot.noGrant(probe.Probe.Principal, probe.Probe.Permission) {
					continue
				}
				row := rows[i]
				if fault == "unknown-negative" && probe.Probe.Permission == "secretmanager.secrets.setIamPolicy" {
					row.Response = strings.ReplaceAll(row.Response, "ALLOW_ACCESS_STATE_NOT_GRANTED", "ALLOW_ACCESS_STATE_UNKNOWN_INFO")
				}
				needed = append(needed, row)
			}
			installBackupAccessSDK(t, c, sdk, needed)
			last := allow
			if fault == "inherited-policy-drift" {
				last.project = strings.Replace(allow.project, "inherited-etag", "changed-etag", 1)
			}
			if fault == "inherited-role-drift" {
				last.security = strings.Replace(allow.security, "security-etag", "changed-etag", 1)
			}
			if fault == "inherited-role-permission-drift" {
				last.security = strings.Replace(allow.security, `"secretmanager.secrets.setIamPolicy"`, `"secretmanager.secrets.setIamPolicy","compute.instances.get"`, 1)
			}
			if fault == "inherited-ancestry-drift" {
				last.ancestry = strings.Replace(allow.ancestry, "987654321", "987654322", 1)
			}
			scriptApplicationAllowAccess(t, sdk, allow, last)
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
			success := fault == "none" || fault == "handover" || fault == "policy-proof" || fault == "handover-policy-proof"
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
					Decisions                                                                []applicationSecretAccessDecision
					AllowSnapshot                                                            json.RawMessage
					MutationAuthorized, AllPrincipalsExcluded, PrincipalIncarnationsVerified bool
				}
				if json.Unmarshal(got.JSON(), &wire) != nil || len(wire.Probes) != len(probes) || len(wire.Decisions) != len(probes) || wire.MutationAuthorized || wire.AllPrincipalsExcluded || wire.PrincipalIncarnationsVerified {
					t.Fatal("incomplete or overstated evidence")
				}
				policyProofs := 0
				for i, d := range wire.Decisions {
					if d.Method == "allow-policy-no-grant" {
						policyProofs++
						if probes[i].Expectation != backupAccessNoGrant || d.Troubleshooter != nil || d.AllowSnapshotSHA256 != backupHash(wire.AllowSnapshot) {
							t.Fatal("fabricated or unbound no-allow evidence")
						}
					} else if d.Method != "troubleshooter" || d.Troubleshooter == nil || d.AllowSnapshotSHA256 != "" {
						t.Fatal("incomplete effective access evidence")
					}
				}
				if policyProofs != len(probes)-len(needed) || (reduced && policyProofs == 0) {
					t.Fatal("policy proofs not used")
				}
				// Two complete allow snapshots, each with three fresh ancestry
				// reads, then two passes of every unresolved or positive tuple:
				// one Troubleshooter request per tuple, each batch of at most 16
				// opened by a fresh identity read.
				if strings.Count(log, "sdk-context") != 2*len(needed) || strings.Count(log, "projects get-ancestors ") != 6 || strings.Count(log, "organizations get-iam-policy ") != 2 || strings.Count(log, "secrets versions list ") != 4 || strings.Count(log, "iam roles describe ") != 12 || !applicationAccessBatchesBracketed(log) {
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

// applicationAllowAccessResponses are the fixture gcloud outputs of one
// complete allow snapshot for the connected evaluation.
type applicationAllowAccessResponses struct {
	ancestry, secret, project, org, writer, security, accessor string
}

func applicationAllowAccessFixtures(t *testing.T, policy, writerRole string, probes []backupAccessProbe, reduced bool) applicationAllowAccessResponses {
	t.Helper()
	permissions := []string{"secretmanager.secrets.setIamPolicy"}
	if !reduced {
		for _, probe := range probes {
			permissions = append(permissions, probe.Probe.Permission)
		}
	}
	slices.Sort(permissions)
	permissions = slices.Compact(permissions)
	return applicationAllowAccessResponses{
		ancestry: `[{"id":"example-project","type":"project"},{"id":"987654321","type":"organization"}]`,
		secret:   policy,
		project:  `{"version":1,"etag":"inherited-etag","bindings":[{"role":"roles/owner","members":["user:operator@example.invalid"]}]}`,
		org:      `{"version":1,"etag":"inherited-etag","bindings":[{"role":"roles/iam.securityAdmin","members":["group:admins@example.invalid"]}]}`,
		writer:   writerRole,
		security: string(escrowTestJSON(t, map[string]any{"name": "roles/iam.securityAdmin", "etag": "security-etag", "stage": "GA", "includedPermissions": permissions})),
		accessor: `{"name":"roles/secretmanager.secretAccessor","etag":"accessor-etag","stage":"GA","includedPermissions":["secretmanager.versions.access"]}`,
	}
}

// applicationAllowAccessSnapshot builds the snapshot production derives from
// these responses, to select the tuples that still need Troubleshooter.
func applicationAllowAccessSnapshot(t *testing.T, r applicationAllowAccessResponses) applicationAllowSnapshot {
	t.Helper()
	snapshot := applicationAllowSnapshot{Ancestors: []backupAuditAncestor{{ID: "123456789", Type: "project"}, {ID: "987654321", Type: "organization"}}}
	normalized, err := googleEscrowSecretPolicyJSON([]byte(r.secret))
	if err != nil {
		t.Fatal("secret policy fixture", err)
	}
	for i, raw := range [][]byte{normalized, []byte(r.project), []byte(r.org)} {
		policy, err := applicationAllowPolicy(raw)
		if err != nil {
			t.Fatal("policy fixture", i, err)
		}
		snapshot.Policies = append(snapshot.Policies, applicationScopedAllowPolicy{Policy: policy})
	}
	for _, raw := range []string{r.writer, r.security, r.accessor} {
		var name struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal([]byte(raw), &name)
		role, err := parseInheritedRole([]byte(raw), name.Name)
		if err != nil {
			t.Fatal("role fixture", err)
		}
		snapshot.Roles = append(snapshot.Roles, role)
	}
	return snapshot
}

// scriptApplicationAllowStatic answers every allow snapshot read with the
// same responses. The secret policy and writer role share their keys with the
// secret state reads and are scripted by the caller.
func scriptApplicationAllowStatic(t *testing.T, sdk string, r applicationAllowAccessResponses) {
	t.Helper()
	scriptResponse(t, sdk, "projects_get-ancestors_example-project", r.ancestry, 0)
	scriptResponse(t, sdk, "projects_get-iam-policy_example-project", r.project, 0)
	scriptResponse(t, sdk, "organizations_get-iam-policy_987654321", r.org, 0)
	scriptResponse(t, sdk, "iam_roles_describe_roles_iam.securityAdmin", r.security, 0)
	scriptResponse(t, sdk, "iam_roles_describe_roles_secretmanager.secretAccessor", r.accessor, 0)
}

// scriptApplicationAllowAccess answers the two allow snapshots: the first
// from first, the second from last. The writer role shares its describe key
// with the secret state reads and is scripted there.
func scriptApplicationAllowAccess(t *testing.T, sdk string, first, last applicationAllowAccessResponses) {
	t.Helper()
	scriptResponseSequence(t, sdk, "projects_get-ancestors_example-project", first.ancestry, first.ancestry, first.ancestry, last.ancestry, last.ancestry, last.ancestry)
	scriptResponseSequence(t, sdk, "projects_get-iam-policy_example-project", first.project, last.project)
	scriptResponseSequence(t, sdk, "organizations_get-iam-policy_987654321", first.org, last.org)
	scriptResponseSequence(t, sdk, "iam_roles_describe_roles_iam.securityAdmin", first.security, last.security)
	scriptResponseSequence(t, sdk, "iam_roles_describe_roles_secretmanager.secretAccessor", first.accessor, last.accessor)
}
