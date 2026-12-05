// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func applicationSecretFixture(t *testing.T) (ApplicationSecretStateRequest, host.AccessConfiguration, host.AccessProfile, map[string]any, map[string]any, []map[string]any) {
	t.Helper()
	c, _ := monitoringStageConfiguration(t)
	desired, err := host.RenderProvisionedAccess(c)
	if err != nil {
		t.Fatal(err)
	}
	p := desired.Profiles()[0]
	identity := EscrowSinkIdentity{"access-" + p.Name, p.Secret, fixedClock().Add(-time.Minute)}
	version := strings.Replace(p.Secret, "projects/example-project/", "projects/123456789/", 1) + "/versions/2"
	claim := EscrowVersionClaim{identity.Key, version, strings.Repeat("a", 64)}
	r := ApplicationSecretStateRequest{c, p.Name, identity, []EscrowVersionClaim{claim}, version}
	metadata := escrowSinkFixture(identity)
	metadata["labels"].(map[string]string)["purpose"] = "application"
	policy := escrowPolicyFixture(IAMCustomRoleName(c.Project(), desired.RoleID()), desired.Writer())
	policy["bindings"] = append(policy["bindings"].([]any), map[string]any{"role": "roles/secretmanager.secretAccessor", "members": p.Readers})
	rows := escrowVersionListFixture(t, claim)
	rows[0]["state"] = "DISABLED"
	return r, desired, p, metadata, policy, rows
}

func TestApplicationSecretStatePinsEveryEnabledVersionAndLatest(t *testing.T) {
	for _, fault := range []string{"none", "handover", "unexpected-enabled", "latest-disabled", "latest-foreign", "latest-changed", "latest-alias", "latest-unknown", "current-disabled", "missing-checksum", "duplicate-version", "version-before-secret", "policy-reader", "policy-writer", "policy-extra", "policy-condition", "metadata-replaced", "replication", "duplicate-json", "null", "scheduled-destroy"} {
		t.Run(fault, func(t *testing.T) {
			r, d, p, meta, policy, rows := applicationSecretFixture(t)
			latest := escrowTestJSON(t, rows[1])
			switch fault {
			case "handover":
				rows[0]["state"] = "ENABLED"
				r.EnabledVersions = append(r.EnabledVersions, EscrowVersionClaim{r.Original.Key, rows[0]["name"].(string), strings.Repeat("b", 64)})
			case "unexpected-enabled":
				rows[0]["state"] = "ENABLED"
			case "latest-disabled":
				latest = escrowTestJSON(t, rows[0])
			case "latest-foreign":
				latest = bytes.Replace(latest, []byte("123456789"), []byte("987654321"), 1)
			case "latest-changed":
				latest = bytes.Replace(latest, []byte("current-etag"), []byte("changed-etag"), 1)
			case "latest-alias":
				latest = bytes.Replace(latest, []byte("/versions/2"), []byte("/versions/latest"), 1)
			case "latest-unknown":
				latest = append([]byte(`{"payload":"unexpected",`), latest[1:]...)
			case "current-disabled":
				rows[1]["state"] = "DISABLED"
			case "missing-checksum":
				delete(rows[1], "clientSpecifiedPayloadChecksum")
			case "duplicate-version":
				rows = append(rows, rows[1])
			case "version-before-secret":
				rows[1]["createTime"] = r.Original.CreatedAt.Add(-time.Second)
			case "policy-reader":
				policy["bindings"].([]any)[1].(map[string]any)["members"] = []string{"allUsers"}
			case "policy-writer":
				policy["bindings"].([]any)[0].(map[string]any)["members"] = []string{"serviceAccount:other@example-project.iam.gserviceaccount.com"}
			case "policy-extra":
				policy["bindings"] = append(policy["bindings"].([]any), map[string]any{"role": "roles/owner", "members": []string{"user:other@example.invalid"}})
			case "policy-condition":
				policy["version"] = 3
				policy["bindings"].([]any)[0].(map[string]any)["condition"] = map[string]string{"expression": "true"}
			case "metadata-replaced":
				meta["createTime"] = fixedClock()
			case "replication":
				rows[1]["replicationStatus"] = map[string]any{"automatic": map[string]any{}}
			case "scheduled-destroy":
				rows[1]["scheduledDestroyTime"] = fixedClock().Add(time.Hour)
			}
			versions := escrowTestJSON(t, rows)
			if fault == "duplicate-json" {
				versions = bytes.Replace(versions, []byte(`"state":"ENABLED"`), []byte(`"state":"ENABLED","state":"ENABLED"`), 1)
			}
			if fault == "null" {
				versions = []byte("null")
			}
			state, err := parseApplicationSecretState(escrowTestJSON(t, meta), escrowTestJSON(t, policy), versions, latest, d, p, r, "123456789", strings.Repeat("c", 64), fixedClock())
			if fault != "none" && fault != "handover" {
				if err == nil || state.LatestVersion != "" {
					t.Fatal("unsafe secret state accepted", fault)
				}
				return
			}
			if err != nil || state.LatestVersion != r.LatestVersion || len(state.Enabled) != len(r.EnabledVersions) {
				t.Fatal("valid exact state refused", err)
			}
			rows[0], rows[1] = rows[1], rows[0]
			again, err := parseApplicationSecretState(escrowTestJSON(t, meta), escrowTestJSON(t, policy), escrowTestJSON(t, rows), latest, d, p, r, "123456789", strings.Repeat("c", 64), fixedClock())
			if err != nil || !sameGrowthRecord(again, state) {
				t.Fatal("provider order affected state", err)
			}
		})
	}
}

func TestApplicationSecretStateConnectedReadsAreFreshAndPayloadFree(t *testing.T) {
	for _, fault := range []string{"none", "handover", "metadata-drift", "policy-drift", "role-drift", "inventory-drift", "latest-drift", "permission", "expired", "clock-reversal", "canceled", "bad-profile", "bad-original", "bad-version", "bad-latest", "alias-duplicate"} {
		t.Run(fault, func(t *testing.T) {
			r, d, _, meta, policy, rows := applicationSecretFixture(t)
			if fault == "handover" {
				rows[0]["state"] = "ENABLED"
				r.EnabledVersions = append(r.EnabledVersions, EscrowVersionClaim{r.Original.Key, rows[0]["name"].(string), strings.Repeat("b", 64)})
			}
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			client.reuseIdentities()
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			id := strings.TrimPrefix(r.Original.Name, "projects/example-project/secrets/")
			metadata := string(escrowTestJSON(t, meta))
			pol := string(escrowTestJSON(t, policy))
			versions := string(escrowTestJSON(t, rows))
			latest := string(escrowTestJSON(t, rows[1]))
			role := string(escrowTestJSON(t, escrowRoleFixture(t)))
			changedMeta, changedPolicy, changedRole, changedVersions, changedLatest := metadata, pol, role, versions, latest
			switch fault {
			case "metadata-drift":
				changedMeta = strings.Replace(metadata, "synthetic-etag", "changed-etag", 1)
			case "policy-drift":
				changedPolicy = strings.Replace(pol, "c3ludGhldGlj", "Y2hhbmdlZA==", 1)
			case "role-drift":
				changedRole = strings.Replace(role, "c3ludGhldGlj", "Y2hhbmdlZA==", 1)
			case "inventory-drift":
				changedVersions = strings.Replace(versions, "older-etag", "changed-etag", 1)
			case "latest-drift":
				changedLatest = strings.Replace(latest, "current-etag", "changed-etag", 1)
			case "bad-profile":
				r.Profile = "unknown"
			case "bad-original":
				r.Original.Name += "-other"
			case "bad-version":
				r.EnabledVersions[0].Version = "projects/other-project/secrets/other/versions/1"
			case "bad-latest":
				r.LatestVersion = strings.TrimSuffix(r.LatestVersion, "2") + "latest"
			case "alias-duplicate":
				r.EnabledVersions = append(r.EnabledVersions, r.EnabledVersions[0])
				r.EnabledVersions[1].Version = strings.Replace(r.EnabledVersions[1].Version, "projects/123456789/", "projects/example-project/", 1)
			}
			scriptResponseSequence(t, sdk, "secrets_describe_"+id, metadata, changedMeta)
			scriptResponseSequence(t, sdk, "secrets_get-iam-policy_"+id, pol, changedPolicy)
			scriptResponseSequence(t, sdk, "secrets_versions_list_"+id, versions, changedVersions)
			scriptResponseSequence(t, sdk, "secrets_versions_describe_latest", latest, changedLatest)
			scriptResponseSequence(t, sdk, "iam_roles_describe_"+d.RoleID(), role, role, changedRole)
			if fault == "permission" {
				scriptResponse(t, sdk, "secrets_versions_list_"+id+".1", "", 1)
			}
			if fault == "expired" || fault == "clock-reversal" {
				calls := 0
				client.clock = func() time.Time {
					calls++
					if calls == 1 {
						return fixedClock()
					}
					if fault == "expired" {
						return fixedClock().Add(time.Minute)
					}
					return fixedClock().Add(-time.Nanosecond)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, err := client.ObserveApplicationSecretState(ctx, "operator@example.invalid", r)
			good := fault == "none" || fault == "handover"
			if good {
				if err != nil || !got.FreshAt(fixedClock()) || got.FreshAt(fixedClock().Add(time.Minute)) || got.StateSHA256() == "" {
					t.Fatal("valid observation failed", err)
				}
				review := hostoperation.ApplicationRotationReview{Schema: "ApplicationRotationReviewV1", Account: "operator@example.invalid", Environment: r.Configuration.Environment(), Profile: r.Profile, Secret: r.Original.Name, SecretMetadataSHA256: got.StateSHA256(), CreatedAt: fixedClock(), ValidUntil: fixedClock().Add(20 * time.Minute), Observation: hostoperation.ApplicationUsersObservation{ConfigurationSHA256: d.SHA256(), Resources: hostoperation.BootResourceIdentity{Project: d.Project(), ProjectNumber: "123456789"}}}
				if !got.MatchesRotationReview(review, fixedClock()) {
					t.Fatal("matching review refused")
				}
				for _, mismatch := range []string{"account", "project", "number", "environment", "configuration", "profile", "secret", "state", "deadline"} {
					changed := review
					switch mismatch {
					case "account":
						changed.Account = "other@example.invalid"
					case "project":
						changed.Observation.Resources.Project = "other-project"
					case "number":
						changed.Observation.Resources.ProjectNumber = "987654321"
					case "environment":
						changed.Environment = "other"
					case "configuration":
						changed.Observation.ConfigurationSHA256 = strings.Repeat("f", 64)
					case "profile":
						changed.Profile = "other"
					case "secret":
						changed.Secret += "-other"
					case "state":
						changed.SecretMetadataSHA256 = strings.Repeat("f", 64)
					case "deadline":
						changed.ValidUntil = fixedClock()
					}
					if got.MatchesRotationReview(changed, fixedClock()) {
						t.Fatal("foreign review accepted", mismatch)
					}
				}
				raw := got.JSON()
				raw[0] = '!'
				if got.JSON()[0] != '{' || !bytes.Contains(got.JSON(), []byte(`"payloadsVerified":false`)) || !bytes.Contains(got.JSON(), []byte(`"mutationAuthorized":false`)) {
					t.Fatal("aliased or overstated observation")
				}
			} else if err == nil || got.SHA256() != "" || got.StateSHA256() != "" {
				t.Fatal("unsafe observation accepted", fault)
			}
			log, logErr := os.ReadFile(filepath.Join(sdk, "commands.log"))
			local := fault == "canceled" || strings.HasPrefix(fault, "bad-")
			if local {
				if !os.IsNotExist(logErr) {
					t.Fatal("invalid input reached provider")
				}
				return
			}
			if logErr != nil {
				t.Fatal(logErr)
			}
			for _, line := range strings.Split(string(log), "\n") {
				if !strings.HasPrefix(line, "secrets ") {
					continue
				}
				for _, forbidden := range []string{"versions access", "versions add", "versions disable", "versions enable", "versions destroy", "--filter", "--limit", "set-iam-policy"} {
					if strings.Contains(line, forbidden) {
						t.Fatal("unsafe metadata command", line)
					}
				}
			}
			if good && (strings.Count(string(log), "secrets describe ") != 2 || strings.Count(string(log), "secrets get-iam-policy ") != 2 || strings.Count(string(log), "secrets versions list ") != 2 || strings.Count(string(log), "secrets versions describe latest ") != 2 || strings.Count(string(log), "iam roles describe ") != 3) {
				t.Fatal("fresh reads reused or missing", string(log))
			}
		})
	}
}

func TestApplicationSecretStateRejectsMalformedTargetBeforeIO(t *testing.T) {
	for _, fault := range []string{"no-versions", "too-many", "missing-hash", "future-origin", "zero-origin", "wrong-key", "latest-not-pinned"} {
		t.Run(fault, func(t *testing.T) {
			r, _, _, _, _, _ := applicationSecretFixture(t)
			switch fault {
			case "no-versions":
				r.EnabledVersions = nil
			case "too-many":
				r.EnabledVersions = append(r.EnabledVersions, r.EnabledVersions[0], r.EnabledVersions[0])
			case "missing-hash":
				r.EnabledVersions[0].HostReportedSHA256 = ""
			case "future-origin":
				r.Original.CreatedAt = fixedClock().Add(time.Second)
			case "zero-origin":
				r.Original.CreatedAt = time.Time{}
			case "wrong-key":
				r.Original.Key = "other"
			case "latest-not-pinned":
				r.LatestVersion = strings.TrimSuffix(r.LatestVersion, "2") + "3"
			}
			if _, _, err := applicationSecretTarget(r, fixedClock()); err == nil {
				t.Fatal("invalid target accepted")
			}
		})
	}
}
