// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

type applicationHistoryResult struct {
	Schema string
	Frame  hostoperation.ControllerFrame
}
type applicationHistoryFrame struct {
	Schema    string          `json:"schema"`
	Kind      string          `json:"kind"`
	Receipt   json.RawMessage `json:"receipt"`
	Succeeded bool            `json:"succeeded"`
	Terminal  bool            `json:"terminal"`
}
type applicationHistorySession struct {
	Schema   string
	Progress control.DeploymentHostSessionProgress
	Verified map[string][]byte
}
type applicationHistoryTerminal struct {
	Schema, OperationID, SessionSHA256 string
	Dependencies                       json.RawMessage
	RecordedAt                         time.Time
}

func applicationHistoryRead(t *testing.T, dir control.StateDirectory, name string, dst any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir.Path(), name))
	if err != nil || json.Unmarshal(raw, dst) != nil {
		t.Fatal("read fixture", name, err)
	}
}
func applicationHistoryWrite(t *testing.T, dir control.StateDirectory, name string, value any) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir.Path(), name), growthSourceJSON(t, value), 0600); err != nil {
		t.Fatal(err)
	}
}
func applicationHistorySessionReceipt(t *testing.T, dir control.StateDirectory, op string, receipt []byte) {
	t.Helper()
	name := "deployment-host-session-" + op + ".outcome.json"
	var session applicationHistorySession
	applicationHistoryRead(t, dir, name, &session)
	session.Verified["access"] = receipt
	applicationHistoryWrite(t, dir, name, session)
	sha := backupHash(growthSourceJSON(t, session))
	gate := "deployment-storage-admission-" + op
	var intent applicationHistoryTerminal
	applicationHistoryRead(t, dir, gate+".deployment-terminal-intent.json", &intent)
	intent.SessionSHA256 = sha
	applicationHistoryWrite(t, dir, gate+".deployment-terminal-intent.json", intent)
	var completion DeploymentCompletion
	applicationHistoryRead(t, dir, gate+".deployment-terminal-result.json", &completion)
	completion.SessionSHA256 = sha
	applicationHistoryWrite(t, dir, gate+".deployment-terminal-result.json", completion)
}

func applicationHistoryFixture(t *testing.T) (control.StateDirectory, string, time.Time, ed25519.PrivateKey) {
	t.Helper()
	dir, a, now := growthSourceFixture(t)
	op := a.Scope().OperationID
	s, err := readDiskGrowthSource(dir, op, now)
	if err != nil {
		t.Fatal(err)
	}
	growthInitialBucketRecords(t, s)
	key := growthOriginalBootRecords(t, s)
	growthOriginalSecretRecords(t, s)
	var input hostoperation.SessionEnrollmentInput
	applicationHistoryRead(t, dir, "deployment-host-enrollment-"+op+".inputs.json", &input)
	at := approvedAt(a).Add(time.Minute + 4*time.Second)
	runner, err := hostoperation.ParseRunnerInput(input.RunnerInput, at)
	if err != nil {
		t.Fatal(err)
	}
	d, err := host.RenderProvisionedAccess(runner.Configuration())
	if err != nil {
		t.Fatal(err)
	}
	p := hostoperation.AccessProtectionPermit{Schema: "HostAccessProtectionV1", ClaimSHA256: strings.Repeat("d", 64), ManifestSHA256: d.ManifestRevision(), ConfigurationSHA256: d.SHA256(), ProtectionSHA256: strings.Repeat("e", 64), ProjectNumber: s.number, ObservedAt: at, ValidUntil: at.Add(time.Minute)}
	version := func(parent, key string) hostoperation.EscrowVersionWrite {
		return hostoperation.EscrowVersionWrite{Key: key, Version: "projects/" + s.number + "/secrets/" + strings.Split(parent, "/")[3] + "/versions/1", SHA256: strings.Repeat("a", 64), AddedAt: at.Add(time.Second), Etag: `"etag"`}
	}
	r := hostoperation.AccessReceipt{Schema: "HostAccessWriteV3", ClaimSHA256: p.ClaimSHA256, ConfigurationSHA256: p.ConfigurationSHA256, ProtectionSHA256: p.ProtectionSHA256, StartedAt: at, CA: version(d.CASecret(), "ca"), Profiles: []hostoperation.AccessProfileReceipt{}, Complete: true}
	r.CA.SHA256 = strings.Repeat("c", 64)
	for i, profile := range d.Profiles() {
		observed := at.Add(2 * time.Second)
		r.Profiles = append(r.Profiles, hostoperation.AccessProfileReceipt{Profile: profile.Name, User: profile.User, Secret: version(profile.Secret, "app-"+profile.Name), Created: true, Identity: hostmongo.ApplicationUserState{User: profile.User, AuthDB: "admin", UserID: fmt.Sprintf("%032x", i+1), OperationID: op, State: "active", DocumentSHA256: strings.Repeat("b", 64), ObservedAt: observed}, Standby: hostmongo.ApplicationUserState{User: profile.StandbyUser, AuthDB: "admin", UserID: fmt.Sprintf("%032x", i+100), OperationID: op, State: "authorizationLocked", DocumentSHA256: strings.Repeat("c", 64), ObservedAt: observed}, Proof: hostmongo.ApplicationAccessProof{User: profile.User, Address: runner.Configuration().PrivateAddress(), Database: profile.Databases[0], Authenticated: true, WriteReadVerified: profile.Role == "readWrite", WrongPasswordRefused: true, AdminReadRefused: true, ObservedAt: observed}})
	}
	raw := growthSourceJSON(t, r)
	document := growthSourceJSON(t, p)
	signed, err := hostoperation.VerifyAccessPermit(input.PublicKey, document, ed25519.Sign(key, document), at)
	if err != nil || signed.ValidateAccessReceipt(raw, d, op, true, at.Add(5*time.Second)) != nil {
		t.Fatal("fixture access invalid", err)
	}
	prefix := "host-admission-" + op + ".protection.access"
	growthSourceWrite(t, dir, prefix+".intent.json", growthRestoreIntent{"DeploymentHostProtectionIntentV1", "access", growthSourceOwner(t, a, at.Add(-time.Millisecond)), growthSourceOwner(t, a, at.Add(-time.Millisecond)), document, ed25519.Sign(key, document)})
	growthSourceWrite(t, dir, prefix+".result.json", applicationHistoryResult{"DeploymentHostProtectionResultV1", hostoperation.ControllerFrame{Kind: "protection-result", Document: growthSourceJSON(t, applicationHistoryFrame{"HostControllerProtectionResultV1", "access", raw, true, false})}})
	growthSourceWrite(t, dir, prefix+".verified.json", struct {
		Schema    string
		Ownership json.RawMessage
	}{"DeploymentHostProtectionVerifiedV1", growthSourceOwner(t, a, at.Add(3*time.Second))})
	applicationHistorySessionReceipt(t, dir, op, raw)
	return dir, op, now, key
}

func TestApplicationHistoryAuthenticatesOriginalCustody(t *testing.T) {
	dir, op, now, _ := applicationHistoryFixture(t)
	h, err := ReadApplicationHistory(dir, op, now)
	if err != nil || h.SHA256() == "" || len(h.receipt.Profiles) == 0 {
		t.Fatal("valid history", err)
	}
	raw := h.JSON()
	raw[0] = '!'
	if h.JSON()[0] != '{' {
		t.Fatal("aliased history")
	}
	// The initial source loader, boot loader and secret loader already exercise
	// their individual semantic faults. This verifies those are mandatory here.
	for name, original := range h.source.files {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir.Path(), name)
			if os.WriteFile(path, []byte(`{}`), 0600) != nil {
				t.Fatal("corrupt")
			}
			defer func() {
				if os.WriteFile(path, original, 0600) != nil {
					t.Fatal("restore")
				}
			}()
			if got, err := ReadApplicationHistory(dir, op, now); err == nil || got != nil {
				t.Fatal("incomplete custody accepted")
			}
			if h.source.unchanged() {
				t.Fatal("snapshot drift missed")
			}
		})
	}
}

func TestApplicationHistoryRejectsAccessHistoryFaults(t *testing.T) {
	dir, op, now, key := applicationHistoryFixture(t)
	original, err := ReadApplicationHistory(dir, op, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"signature", "claim", "project", "before-enrollment", "after-session", "failed", "terminal", "wrong-kind", "result-signature", "receipt-mismatch", "ca", "foreign-address", "duplicate-uuid", "standby-active", "foreign-operation", "late-user", "issued-owner", "dispatch-owner", "verified-owner", "future-verification", "unknown", "duplicate-json"} {
		t.Run(fault, func(t *testing.T) {
			defer func() {
				for name, raw := range original.source.files {
					if os.WriteFile(filepath.Join(dir.Path(), name), raw, 0600) != nil {
						t.Fatal("restore")
					}
				}
			}()
			prefix := "host-admission-" + op + ".protection.access"
			var intent growthRestoreIntent
			var result applicationHistoryResult
			var frame applicationHistoryFrame
			var p hostoperation.AccessProtectionPermit
			var r hostoperation.AccessReceipt
			var verified struct {
				Schema    string
				Ownership json.RawMessage
			}
			applicationHistoryRead(t, dir, prefix+".intent.json", &intent)
			applicationHistoryRead(t, dir, prefix+".result.json", &result)
			applicationHistoryRead(t, dir, prefix+".verified.json", &verified)
			if json.Unmarshal(result.Frame.Document, &frame) != nil || json.Unmarshal(frame.Receipt, &r) != nil || json.Unmarshal(intent.Document, &p) != nil {
				t.Fatal("decode")
			}
			switch fault {
			case "claim":
				p.ClaimSHA256 = strings.Repeat("f", 64)
				r.ClaimSHA256 = p.ClaimSHA256
			case "project":
				p.ProjectNumber = "987654321"
			case "before-enrollment":
				p.ObservedAt = p.ObservedAt.Add(-time.Minute)
			case "after-session":
				p.ValidUntil = p.ObservedAt.Add(4 * time.Minute)
			case "failed":
				frame.Succeeded = false
			case "terminal":
				frame.Terminal = true
			case "wrong-kind":
				frame.Kind = "escrow"
			case "result-signature":
				result.Frame.Signature = []byte{1}
			case "ca":
				r.CA.SHA256 = strings.Repeat("a", 64)
			case "foreign-address":
				r.Profiles[0].Proof.Address = "10.99.0.9"
			case "duplicate-uuid":
				r.Profiles[0].Standby.UserID = r.Profiles[0].Identity.UserID
			case "standby-active":
				r.Profiles[0].Standby.State = "active"
			case "foreign-operation":
				r.Profiles[0].Identity.OperationID = "op-ffffffffffffffff"
			case "late-user":
				r.Profiles[0].Standby.ObservedAt = p.ObservedAt.Add(20 * time.Second)
			case "issued-owner":
				intent.IssuedOwnership = json.RawMessage(`{}`)
			case "dispatch-owner":
				intent.DispatchOwnership = json.RawMessage(`{}`)
			case "verified-owner":
				verified.Ownership = json.RawMessage(`{}`)
			case "future-verification":
				s, err := readDiskGrowthSource(dir, op, now)
				if err != nil {
					t.Fatal(err)
				}
				verified.Ownership = growthSourceOwner(t, s.approval, p.ObservedAt.Add(20*time.Second))
			}
			intent.Document = growthSourceJSON(t, p)
			intent.Signature = ed25519.Sign(key, intent.Document)
			if fault == "signature" {
				intent.Signature[0] ^= 1
			}
			frame.Receipt = growthSourceJSON(t, r)
			if fault != "receipt-mismatch" {
				applicationHistorySessionReceipt(t, dir, op, frame.Receipt)
			} else {
				frame.Receipt = bytes.Replace(frame.Receipt, []byte(strings.Repeat("a", 64)), []byte(strings.Repeat("b", 64)), 1)
			}
			result.Frame.Document = growthSourceJSON(t, frame)
			applicationHistoryWrite(t, dir, prefix+".intent.json", intent)
			applicationHistoryWrite(t, dir, prefix+".result.json", result)
			applicationHistoryWrite(t, dir, prefix+".verified.json", verified)
			if fault == "unknown" || fault == "duplicate-json" {
				extra := `{"Extra":true,`
				if fault == "duplicate-json" {
					extra = `{"Kind":"access",`
				}
				if os.WriteFile(filepath.Join(dir.Path(), prefix+".intent.json"), append([]byte(extra), growthSourceJSON(t, intent)[1:]...), 0600) != nil {
					t.Fatal("write")
				}
			}
			if got, err := ReadApplicationHistory(dir, op, now); err == nil || got != nil {
				t.Fatal("invalid history accepted", fault)
			}
		})
	}
}

func TestApplicationHistoryConnectsOriginalVersionToFreshMetadata(t *testing.T) {
	dir, op, now, _ := applicationHistoryFixture(t)
	original, err := ReadApplicationHistory(dir, op, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, access := range []bool{false, true} {
		for _, fault := range []string{"none", "nil", "unknown-profile", "changed-before", "changed-during", "later-version"} {
			t.Run(fmt.Sprintf("access=%t/%s", access, fault), func(t *testing.T) {
				defer func() {
					for name, raw := range original.source.files {
						if os.WriteFile(filepath.Join(dir.Path(), name), raw, 0600) != nil {
							t.Fatal("restore")
						}
					}
				}()
				h, err := ReadApplicationHistory(dir, op, now)
				if err != nil {
					t.Fatal(err)
				}
				d, err := host.RenderProvisionedAccess(h.configuration)
				if err != nil {
					t.Fatal(err)
				}
				p := d.Profiles()[0]
				profile := p.Name
				identity := h.secrets[p.Secret]
				version := h.receipt.Profiles[0].Secret
				client, sdk := testReadClient(t, "valid", 30*time.Second)
				client.clock = func() time.Time { return now }
				if os.Mkdir(filepath.Join(sdk, "responses"), 0700) != nil {
					t.Fatal("responses")
				}
				meta := escrowSinkFixture(identity)
				meta["labels"].(map[string]string)["purpose"] = "application"
				policy := escrowPolicyFixture(IAMCustomRoleName(d.Project(), d.RoleID()), d.Writer())
				policy["bindings"] = append(policy["bindings"].([]any), map[string]any{"role": "roles/secretmanager.secretAccessor", "members": p.Readers})
				row := escrowVersionListFixture(t, EscrowVersionClaim{identity.Key, version.Version, version.SHA256})[1]
				row["createTime"] = version.AddedAt
				if fault == "later-version" {
					row["name"] = strings.TrimSuffix(version.Version, "1") + "2"
				}
				id := strings.Split(p.Secret, "/")[3]
				scriptResponse(t, sdk, "secrets_describe_"+id, string(escrowTestJSON(t, meta)), 0)
				scriptResponse(t, sdk, "secrets_get-iam-policy_"+id, string(escrowTestJSON(t, policy)), 0)
				scriptResponse(t, sdk, "secrets_versions_list_"+id, string(escrowTestJSON(t, []any{row})), 0)
				scriptResponse(t, sdk, "secrets_versions_describe_latest", string(escrowTestJSON(t, row)), 0)
				scriptResponse(t, sdk, "iam_roles_describe_"+d.RoleID(), string(escrowTestJSON(t, escrowRoleFixture(t))), 0)
				if access {
					request, err := h.originalApplicationSecretRequest(profile)
					if err != nil {
						t.Fatal(err)
					}
					probes, err := applicationSecretAccessProbes(request, "123456789", now)
					if err != nil {
						t.Fatal(err)
					}
					var responses []backupAccessSDKFixture
					common := commandContext{account: h.source.inputs.Account, project: d.Project(), projectNumber: "123456789"}
					for _, probe := range probes {
						response := backupAccessWire("CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED")
						if probe.Expectation == backupAccessGranted {
							response = backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED")
						}
						responses = append(responses, backupAccessSDKRow(t, common, probe.Probe, response))
					}
					installBackupAccessSDK(t, client, sdk, responses)
					scriptApplicationAllowStatic(t, sdk, applicationAllowAccessFixtures(t, string(escrowTestJSON(t, policy)), string(escrowTestJSON(t, escrowRoleFixture(t))), probes, false))
				}
				mutate := func() {
					if os.WriteFile(filepath.Join(dir.Path(), "host-admission-"+op+".protection.access.verified.json"), []byte(`{}`), 0600) != nil {
						t.Fatal("change")
					}
				}
				switch fault {
				case "nil":
					h = nil
				case "unknown-profile":
					profile = "unknown"
				case "changed-before":
					mutate()
				case "changed-during":
					calls := 0
					client.clock = func() time.Time {
						calls++
						if calls == 5 {
							mutate()
						}
						return now
					}
				}
				var got interface {
					FreshAt(time.Time) bool
					SHA256() string
				}
				if access {
					got, err = client.ObserveOriginalApplicationSecretAccess(context.Background(), h, profile)
				} else {
					got, err = client.ObserveOriginalApplicationSecretState(context.Background(), h, profile)
				}
				if fault == "none" {
					if err != nil || !got.FreshAt(now) {
						t.Fatal("valid observation", err)
					}
					// Only the rotation review's access check may take five
					// minutes; everything else keeps one.
					window := min(client.evidenceTTL, time.Minute)
					if access {
						window = min(client.evidenceTTL, applicationRotationReviewWindow)
					}
					if !got.FreshAt(now.Add(window-time.Nanosecond)) || got.FreshAt(now.Add(window)) {
						t.Fatal("observation window", access, window)
					}
				} else if err == nil || got.SHA256() != "" {
					t.Fatal("unsafe observation", fault)
				}
				if fault == "nil" || fault == "unknown-profile" || fault == "changed-before" {
					if _, err := os.Stat(filepath.Join(sdk, "commands.log")); !os.IsNotExist(err) {
						t.Fatal("invalid history reached provider")
					}
				}
			})
		}
	}
}
