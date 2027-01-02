// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"go.mongodb.org/mongo-driver/v2/bson"
	"golang.org/x/crypto/ssh"
)

func TestApplyApprovedDeploymentEscrowDisconnectThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	if path := os.Getenv("CTRLDB_TEST_PROCESS_TRACE"); path != "" {
		traceProviderProcesses(t, path)
	}
	runApprovedStorageFactoryWithApply(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll"}, func(t *testing.T, f deploymentApplySDKFixture) {
		// Exercise the CLI lifetime against the one-minute host evidence cap.
		f.Client.evidenceTTL = observation.MaxEvidenceLifetime // the live CLI's value
		result, reached, err := runPublicApplyHostFixture(t, f, serveEscrowProtectedHostSession, func() { seedApplyEscrowReadiness(t, f) })
		verifyPublicApplyStopped(t, f, result, reached, err, control.DeploymentHostSessionProgress{AdmissionDispatched: true, ClaimRecorded: true, Initialized: true, ProtectionReady: true, ProtectionCompleted: 0})
	})
}

func TestApplyApprovedDeploymentProtectionDisconnectThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	if path := os.Getenv("CTRLDB_TEST_PROCESS_TRACE"); path != "" {
		traceProviderProcesses(t, path)
	}
	runApprovedStorageFactoryWithApply(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll"}, func(t *testing.T, f deploymentApplySDKFixture) {
		f.Client.evidenceTTL = observation.MaxEvidenceLifetime // the live CLI's value
		peer := func(conn net.Conn, server *ssh.ServerConfig, enrollment hostoperation.SessionEnrollmentInput) error {
			return serveProtectedHostSession(conn, server, enrollment, 4, func(receipt hostoperation.AccessReceipt) error {
				return publishApplyAccessVersions(f.State.SDK, receipt)
			}, func(desired host.EscrowConfiguration, receipt hostoperation.EscrowWriteReceipt) error {
				return publishApplyEscrowVersions(f.State.SDK, desired, receipt, "")
			})
		}
		result, reached, err := runPublicApplyHostFixture(t, f, peer, func() { seedApplyEscrowReadiness(t, f) })
		verifyPublicApplyStopped(t, f, result, reached, err, control.DeploymentHostSessionProgress{AdmissionDispatched: true, ClaimRecorded: true, Initialized: true, ProtectionReady: true, ProtectionCompleted: 4})
	})
}

func seedApplyEscrowReadiness(t *testing.T, f deploymentApplySDKFixture) {
	t.Helper()
	unlock, err := lockStorageFactoryState(f.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	raw, err := os.ReadFile(f.Path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("original state", err)
	}
	var plan struct{ Manifest json.RawMessage }
	if json.Unmarshal(f.Plan.JSON(), &plan) != nil {
		t.Fatal("plan manifest")
	}
	manifest, err := config.DecodeManifest(plan.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ProvisioningConfigurationFromManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	desired, err := host.RenderProvisionedEscrow(cfg)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(value any) string {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	scriptResponse(t, state.SDK, "projects_get-ancestors_"+cfg.Project(), encode([]map[string]string{{"id": cfg.Project(), "type": "project"}}), 0)
	scriptProjected(t, state.SDK, "projects_get-iam-policy_"+cfg.Project(), "--format=json(bindings,etag,version)", encode(state.MetricsPolicy))
	var audit map[string]any
	if json.Unmarshal([]byte(backupAuditComplete), &audit) != nil {
		t.Fatal("audit fixture")
	}
	audit["etag"] = state.MetricsPolicy["etag"]
	scriptProjected(t, state.SDK, "projects_get-iam-policy_"+cfg.Project(), "--format=json(etag,auditConfigs)", encode(audit))
	scriptResponse(t, state.SDK, "iam_roles_describe_roles_viewer", `{"name":"roles/viewer","stage":"GA","etag":"AQAB","includedPermissions":["resourcemanager.projects.get"]}`, 0)
	// Custom-role replies already come from their actual creation requests.
	selectFields := func(source map[string]any, fields string) map[string]any {
		result := map[string]any{}
		for _, key := range strings.Split(fields, ",") {
			if value, ok := source[key]; ok {
				result[key] = value
			}
		}
		return result
	}
	instance := selectFields(state.Instance, "id,name,selfLink,zone,creationTimestamp,status,disks")
	key := "compute_instances_describe_" + fmt.Sprint(state.Instance["id"])
	scriptProjected(t, state.SDK, key, "--format=json("+hostInstanceProjection+")", encode(instance))
	instance["serviceAccounts"] = state.Instance["serviceAccounts"]
	scriptProjected(t, state.SDK, key, "--format=json("+hostBackupIdentityProjection+")", encode(instance))
	for _, disk := range state.Disks {
		scriptProjected(t, state.SDK, "compute_disks_describe_"+fmt.Sprint(disk["id"]), "--format=json("+hostDiskProjection+")", encode(selectFields(disk, hostDiskProjection)))
	}
	writer := state.Identities["host-identity"].IAMServiceAccountObservation
	scriptProjected(t, state.SDK, "iam_service-accounts_describe_"+writer.UniqueID, iamServiceAccountFields, encode(writer))
	first := strings.Split(desired.Secrets()[0].Name, "/")
	number := strings.Split(fmt.Sprint(state.EscrowSecrets[first[3]]["name"]), "/")[1]
	probes, err := escrowWriteAccessProbes(desired, number)
	if err != nil {
		t.Fatal(err)
	}
	if state.GrowthIAM == nil {
		state.GrowthIAM = map[string]json.RawMessage{}
	}
	for _, probe := range probes {
		target := sdkIAMContextTarget{Account: f.Options.Approval.Scope().Account, Project: cfg.Project(), ProjectNumber: number, Probe: probe.Probe}
		overall, allow := "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED"
		if probe.Expectation == backupAccessNoGrant {
			overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
		}
		state.GrowthIAM[backupHash([]byte(encode(target)))] = json.RawMessage(iamContextFixture(t, target, overall, allow, "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED"))
	}
	seedApplyBackupAccess(t, &state, cfg, number, f.Options.Approval.Scope().Account)
	for id := range state.EscrowSecrets {
		scriptProjected(t, state.SDK, "secrets_versions_list_"+id, "--format=json(name,state)", "[]")
	}
	if err := os.WriteFile(f.Path, []byte(encode(state)), 0600); err != nil {
		t.Fatal(err)
	}
}

func serveEscrowProtectedHostSession(conn net.Conn, server *ssh.ServerConfig, enrollment hostoperation.SessionEnrollmentInput) error {
	return serveProtectedHostSession(conn, server, enrollment, 1, nil)
}

func serveProtectedHostSession(conn net.Conn, server *ssh.ServerConfig, enrollment hostoperation.SessionEnrollmentInput, stopAfter int, publishAccess func(hostoperation.AccessReceipt) error, publishers ...applyEscrowPublisher) error {
	return serveProtectedHostSessionThen(conn, server, enrollment, stopAfter, publishAccess, nil, publishers...)
}

type applyEscrowPublisher func(host.EscrowConfiguration, hostoperation.EscrowWriteReceipt) error

type applyProtectionContinuation func(io.ReadWriter, ed25519.PublicKey, hostoperation.ValidatedRunnerInput, hostoperation.Request, string, uint64, hostmongo.BackupDispatchReceipt) error

func serveProtectedHostSessionThen(conn net.Conn, server *ssh.ServerConfig, enrollment hostoperation.SessionEnrollmentInput, stopAfter int, publishAccess func(hostoperation.AccessReceipt) error, next applyProtectionContinuation, publishers ...applyEscrowPublisher) error {
	if len(publishers) > 1 {
		return errors.New("ambiguous escrow publisher")
	}
	public := ed25519.PublicKey(enrollment.PublicKey)
	return servePreparedHostSession(conn, server, enrollment.RunnerInput, public, func(channel io.ReadWriter, input hostoperation.ValidatedRunnerInput, request hostoperation.Request, claim string) error {
		sequence, completed := uint64(0), 0
		if next != nil {
			stopAfter = len(input.CommandKinds())
		}
		var escrowChain hostoperation.EscrowStepChain
		var storageChain hostoperation.PBMStorageStepChain
		var storagePrior hostoperation.PBMStorageStepReceipt
		for {
			frame, err := readTestControllerFrame(channel)
			if err != nil {
				return fmt.Errorf("escrow peer after %d proofs: %w", sequence, err)
			}
			if len(frame.Signature) != ed25519.SignatureSize || !ed25519.Verify(public, frame.Document, frame.Signature) {
				return errors.New("unsigned protection command")
			}
			switch frame.Kind {
			case "ownership":
				sequence++
				var proof hostoperation.ControllerOwnershipProof
				if json.Unmarshal(frame.Document, &proof) != nil || proof.ClaimSHA256 != claim || proof.Sequence != sequence {
					return errors.New("ownership binding")
				}
				ack, _ := json.Marshal(hostoperation.ControllerOwnershipAcknowledgement{Schema: "HostControllerOwnershipRecordedV1", ClaimSHA256: claim, Sequence: sequence, ProofSHA256: backupHash(frame.Document)})
				if err := writeTestControllerFrame(channel, hostoperation.ControllerFrame{Kind: "ownership-recorded", Document: ack}); err != nil {
					return err
				}
				if sequence == 1 {
					if err := writeTestHostInitialization(channel, request, claim); err != nil {
						return err
					}
					ready, _ := json.Marshal(struct {
						Schema      string `json:"schema"`
						ClaimSHA256 string `json:"claimSHA256"`
					}{"HostControllerProtectionReadyV1", claim})
					if err := writeTestControllerFrame(channel, hostoperation.ControllerFrame{Kind: "protection-ready", Document: ready}); err != nil {
						return err
					}
				}
				if completed == stopAfter {
					_, _ = readTestControllerFrame(channel)
					return nil
				}
			case "escrow":
				if completed != 0 {
					return errors.New("repeated escrow command")
				}
				verified, err := hostoperation.VerifyEscrowStepPermit(public, frame.Document, frame.Signature, time.Now().UTC())
				if err != nil {
					return err
				}
				var permit hostoperation.EscrowStepProtectionPermit
				if json.Unmarshal(frame.Document, &permit) != nil || permit.Protection.ClaimSHA256 != claim {
					return errors.New("escrow claim")
				}
				desired, err := host.RenderProvisionedEscrow(input.Configuration())
				if err != nil {
					return err
				}
				now := time.Now().UTC()
				receipt := hostoperation.EscrowStepReceipt{Schema: "HostEscrowStepWriteV1", ClaimSHA256: claim, ConfigurationSHA256: permit.Protection.ConfigurationSHA256, Step: permit.Step, PermitSHA256: backupHash(frame.Document), PreviousReceiptSHA256: permit.PreviousReceiptSHA256, StartedAt: now, CompletedAt: now, Complete: true}
				publication := hostoperation.EscrowWriteReceipt{Versions: []hostoperation.EscrowVersionWrite{}}
				if permit.Step != "seal" {
					for _, secret := range desired.Secrets() {
						if secret.Key != permit.Step {
							continue
						}
						parts := strings.Split(secret.Name, "/")
						version := hostoperation.EscrowVersionWrite{Key: secret.Key, Version: "projects/" + permit.Protection.ProjectNumber + "/secrets/" + parts[3] + "/versions/1", SHA256: strings.Repeat("a", 64), AddedAt: now, Etag: `"etag"`}
						receipt.Version = &version
						publication.Versions = append(publication.Versions, version)
					}
				}
				receiptRaw, _ := json.Marshal(receipt)
				nextChain, err := escrowChain.AcceptReceipt(verified, receiptRaw, desired, claim, request.ExpiresAt, time.Now().UTC())
				if err != nil {
					return err
				}
				escrowChain = nextChain
				if len(publishers) == 1 && receipt.Version != nil {
					if err := publishers[0](desired, publication); err != nil {
						return err
					}
				}
				result, _ := json.Marshal(struct {
					Schema    string          `json:"schema"`
					Kind      string          `json:"kind"`
					Receipt   json.RawMessage `json:"receipt"`
					Succeeded bool            `json:"succeeded"`
					Terminal  bool            `json:"terminal"`
				}{"HostControllerProtectionResultV1", "escrow", receiptRaw, true, false})
				if len(publishers) == 0 {
					// The escrow disconnect leaves the write unpublished and
					// stops after one ownership renewal. The controller may
					// dispatch the first step in either ownership window,
					// depending on when its escrow evidence is collected, so
					// hold the report until proof 2 is acknowledged.
					for sequence < 2 {
						renewal, err := readTestControllerFrame(channel)
						if err != nil {
							return fmt.Errorf("escrow peer awaiting proof %d: %w", sequence+1, err)
						}
						if renewal.Kind != "ownership" || len(renewal.Signature) != ed25519.SignatureSize || !ed25519.Verify(public, renewal.Document, renewal.Signature) {
							return errors.New("escrow peer: unexpected frame before ownership renewal")
						}
						sequence++
						var proof hostoperation.ControllerOwnershipProof
						if json.Unmarshal(renewal.Document, &proof) != nil || proof.ClaimSHA256 != claim || proof.Sequence != sequence {
							return errors.New("ownership binding")
						}
						ack, _ := json.Marshal(hostoperation.ControllerOwnershipAcknowledgement{Schema: "HostControllerOwnershipRecordedV1", ClaimSHA256: claim, Sequence: sequence, ProofSHA256: backupHash(renewal.Document)})
						if err := writeTestControllerFrame(channel, hostoperation.ControllerFrame{Kind: "ownership-recorded", Document: ack}); err != nil {
							return err
						}
					}
					return writeTestControllerFrame(channel, hostoperation.ControllerFrame{Kind: "protection-result", Document: result})
				}
				if err := writeTestControllerFrame(channel, hostoperation.ControllerFrame{Kind: "protection-result", Document: result}); err != nil {
					return err
				}
				if escrowChain.Complete() {
					completed++
				}
			case "storage", "recover-catalog", "recover-data", "recover-accounts", "access", "backup":
				kinds := input.CommandKinds()
				if completed >= len(kinds) || frame.Kind != kinds[completed] {
					return errors.New("protection ordering")
				}
				var receipt []byte
				if strings.HasPrefix(frame.Kind, "recover-") {
					receipt, err = testRecoveryReceipt(frame, public, claim, storageChain.FinalStorageReceipt())
				} else {
					receipt, err = testApplyProtectionReceipt(frame, input, request, publishAccess, storagePrior)
				}
				if err != nil {
					return err
				}
				if frame.Kind == "recover-data" {
					for finished := time.Now().Add(testRecoveryRestoreTime); time.Now().Before(finished); {
						renewal, err := readTestControllerFrame(channel)
						if err != nil || renewal.Kind != "ownership" || !ed25519.Verify(public, renewal.Document, renewal.Signature) {
							return fmt.Errorf("ownership during the restore: %q %w", renewal.Kind, err)
						}
						sequence++
						var proof hostoperation.ControllerOwnershipProof
						if json.Unmarshal(renewal.Document, &proof) != nil || proof.ClaimSHA256 != claim || proof.Sequence != sequence {
							return errors.New("ownership binding during the restore")
						}
						ack, _ := json.Marshal(hostoperation.ControllerOwnershipAcknowledgement{Schema: "HostControllerOwnershipRecordedV1", ClaimSHA256: claim, Sequence: sequence, ProofSHA256: backupHash(renewal.Document)})
						if err := writeTestControllerFrame(channel, hostoperation.ControllerFrame{Kind: "ownership-recorded", Document: ack}); err != nil {
							return err
						}
					}
				}
				result, _ := json.Marshal(struct {
					Schema    string          `json:"schema"`
					Kind      string          `json:"kind"`
					Receipt   json.RawMessage `json:"receipt"`
					Succeeded bool            `json:"succeeded"`
					Terminal  bool            `json:"terminal"`
				}{"HostControllerProtectionResultV1", frame.Kind, receipt, true, false})
				if err := writeTestControllerFrame(channel, hostoperation.ControllerFrame{Kind: "protection-result", Document: result}); err != nil {
					return err
				}
				if frame.Kind == "storage" {
					verified, err := hostoperation.VerifyPBMStorageStepPermit(public, frame.Document, frame.Signature, time.Now().UTC())
					if err != nil {
						return err
					}
					desired, err := host.RenderProvisionedPBMStorage(input.Configuration())
					if err != nil {
						return err
					}
					nextChain, err := storageChain.AcceptReceipt(verified, receipt, desired, verified.Permit().Protection.Request, backupHash(public), time.Now().UTC())
					if err != nil {
						return err
					}
					storageChain = nextChain
					if err := json.Unmarshal(receipt, &storagePrior); err != nil {
						return err
					}
					if storageChain.Complete() {
						completed++
					}
				} else {
					completed++
				}
				if testRecoveryProgress != nil && completed < len(kinds) {
					testRecoveryProgress(kinds[completed])
				}
				if frame.Kind == "backup" && next != nil {
					var dispatch hostmongo.BackupDispatchReceipt
					if json.Unmarshal(receipt, &dispatch) != nil {
						return errors.New("backup dispatch receipt")
					}
					return next(channel, public, input, request, claim, sequence, dispatch)
				}
			default:
				return fmt.Errorf("unexpected protection command %s", frame.Kind)
			}
		}
	})
}

// Replies retain the actual created policy/tag identities. Only the evaluated
// permissions are scripted; the ordinary provider parsers and binding checks run.
func seedApplyBackupAccess(t *testing.T, state *storageFactorySDKState, cfg config.ProvisioningConfiguration, number, account string) {
	t.Helper()
	tagName := func(kind string) string {
		var operation struct{ Response struct{ Name string } }
		if json.Unmarshal(state.Backup[kind], &operation) != nil || operation.Response.Name == "" {
			t.Fatal("created tag missing", kind)
		}
		return operation.Response.Name
	}
	request := func(class, identity, suffix, tag string) (BackupDenyRequest, string) {
		policyID := "ctrldb-" + cfg.Environment() + "-backup-" + suffix
		raw, err := os.ReadFile(filepath.Join(state.SDK, "responses", "iam_policies_get_"+policyID))
		var policy struct {
			UID string `json:"uid"`
		}
		if err != nil || json.Unmarshal(raw, &policy) != nil || policy.UID == "" {
			t.Fatal("created deny missing", err)
		}
		return BackupDenyRequest{Configuration: cfg, Class: class, ProjectNumber: number, PolicyID: policyID, TagKeyID: tagName("backup-tag-key"), TagValueID: tagName(tag), Writer: state.Identities[identity].IAMServiceAccountObservation}, policy.UID
	}
	var r BackupConfigurationRequest
	r.Home, r.HomePolicyUID = request(BackupHome, "host-identity", "home", "backup-tag-home")
	r.DR, r.DRPolicyUID = request(BackupDR, "transfer-identity", "dr", "backup-tag-dr")
	probes, err := backupAccessProbes(account, r)
	if err != nil {
		t.Fatal(err)
	}
	for _, probe := range probes {
		target := sdkIAMContextTarget{Account: account, Project: cfg.Project(), ProjectNumber: number, Probe: probe.Probe}
		raw, _ := json.Marshal(target)
		overall, allow, deny := "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED"
		switch probe.Expectation {
		case backupAccessDenied:
			overall, deny = "CANNOT_ACCESS", "DENY_ACCESS_STATE_DENIED"
		case backupAccessNoGrant:
			overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
		}
		state.GrowthIAM[backupHash(raw)] = json.RawMessage(iamContextFixture(t, target, overall, allow, deny, "PAB_ACCESS_STATE_ALLOWED"))
		if probe.Expectation == backupAccessDenied {
			unresolved := iamContextFixture(t, target, "UNKNOWN_INFO", allow, "DENY_ACCESS_STATE_UNKNOWN_INFO", "PAB_ACCESS_STATE_ALLOWED")
			seedBackupDenySDKRow(t, state, r, target, unresolved)
		}
	}
	scriptResponse(t, state.SDK, "iam_service-accounts_keys_list", "[]", 0)
}

func publishApplyAccessVersions(sdk string, receipt hostoperation.AccessReceipt) error {
	versions := []hostoperation.EscrowVersionWrite{receipt.CA}
	for _, profile := range receipt.Profiles {
		versions = append(versions, profile.Secret)
	}
	for _, version := range versions {
		parts := strings.Split(version.Version, "/")
		if len(parts) != 6 {
			return errors.New("access version identity")
		}
		// Both listing projections: the legacy name/state listing and the
		// full escrow projection the Go versions reader requests.
		metadata := []map[string]any{{"name": version.Version, "createTime": version.AddedAt, "state": "ENABLED", "etag": version.Etag, "clientSpecifiedPayloadChecksum": true}}
		for projection, value := range map[string]any{escrowVersionsProjection: metadata, "json(name,state)": []secretVersionRow{{Name: version.Version, State: "ENABLED"}}} {
			raw, err := json.Marshal(value)
			if err != nil {
				return err
			}
			name := "secrets_versions_list_" + parts[3] + "." + backupHash([]byte("--format="+projection))
			if err := os.WriteFile(filepath.Join(sdk, "responses", name), raw, 0600); err != nil {
				return err
			}
		}
	}
	return nil
}

func testApplyProtectionReceipt(frame hostoperation.ControllerFrame, input hostoperation.ValidatedRunnerInput, request hostoperation.Request, publishAccess func(hostoperation.AccessReceipt) error, prior hostoperation.PBMStorageStepReceipt) ([]byte, error) {
	now := time.Now().UTC()
	switch frame.Kind {
	case "storage":
		var permit hostoperation.PBMStorageStepProtectionPermit
		if json.Unmarshal(frame.Document, &permit) != nil {
			return nil, errors.New("storage permit")
		}
		p := permit.Protection
		r := hostoperation.PBMStorageStepReceipt{Schema: "HostPBMStorageStepV1", Step: permit.Step, ClaimSHA256: p.Request.ClaimSHA256, ContainerID: p.Request.ContainerID, ConfigurationSHA256: p.Request.ConfigurationSHA256, PermitSHA256: backupHash(frame.Document), PreviousReceiptSHA256: permit.PreviousReceiptSHA256, StartedAt: now, CompletedAt: now, Complete: true, Progress: prior.Progress, Storage: prior.Storage}
		switch permit.Step {
		case "admit":
		case "intent":
			r.Progress.CompletedStep = "prepare"
			r.Progress.Intent = hostmongo.PBMStorageWriteIntent{ConfigID: strings.Repeat("1", 24), DocumentSHA256: strings.Repeat("b", 64), ConfigurationSHA256: p.Request.ConfigurationSHA256, ManifestSHA256: p.Request.ManifestSHA256, Epoch: hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}}
		case "insert":
			r.Progress.CompletedStep = "insert"
			r.Progress.InsertDispatched, r.Progress.InsertAcknowledged = true, true
			r.Progress.InsertDispatchedAt, r.Progress.InsertAcknowledgedAt = now, now
		case "readback", "record":
			intent := r.Progress.Intent
			r.Progress.CompletedStep = permit.Step
			r.Progress.Observed = hostmongo.PBMStorageSnapshot{ConfigID: intent.ConfigID, DocumentSHA256: intent.DocumentSHA256, ConfigurationSHA256: intent.ConfigurationSHA256, ManifestSHA256: intent.ManifestSHA256, Epoch: intent.Epoch, ClusterTime: hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}, ObservedAt: now}
			if permit.Step == "record" {
				r.Storage = hostoperation.PBMStorageReceipt{Schema: "HostPBMStorageV1", ClaimSHA256: r.ClaimSHA256, ContainerID: r.ContainerID, ProtectionSHA256: p.ProtectionSHA256, Intent: intent, Observed: r.Progress.Observed}
			}
		case "verify":
			r.Progress.CompletedStep = "verify"
		case "seal":
		default:
			return nil, errors.New("storage step")
		}
		return json.Marshal(r)
	case "access":
		var permit hostoperation.AccessProtectionPermit
		if json.Unmarshal(frame.Document, &permit) != nil {
			return nil, errors.New("access permit")
		}
		desired, err := host.RenderProvisionedAccess(input.Configuration())
		if err != nil {
			return nil, err
		}
		version := func(parent, key string) hostoperation.EscrowVersionWrite {
			return hostoperation.EscrowVersionWrite{Key: key, Version: "projects/" + permit.ProjectNumber + "/secrets/" + strings.Split(parent, "/")[3] + "/versions/1", SHA256: strings.Repeat("a", 64), AddedAt: now, Etag: `"etag"`}
		}
		receipt := hostoperation.AccessReceipt{Schema: "HostAccessWriteV3", ClaimSHA256: permit.ClaimSHA256, ConfigurationSHA256: permit.ConfigurationSHA256, ProtectionSHA256: permit.ProtectionSHA256, StartedAt: now, CA: version(desired.CASecret(), "ca"), Profiles: []hostoperation.AccessProfileReceipt{}, Complete: true}
		receipt.CA.SHA256 = request.CASHA256
		for i, profile := range desired.Profiles() {
			proof := hostmongo.ApplicationAccessProof{User: profile.User, Address: input.Configuration().PrivateAddress(), Database: profile.Databases[0], Authenticated: true, WriteReadVerified: profile.Role == "readWrite", WrongPasswordRefused: true, AdminReadRefused: true, ObservedAt: now}
			receipt.Profiles = append(receipt.Profiles, hostoperation.AccessProfileReceipt{Profile: profile.Name, User: profile.User, Secret: version(profile.Secret, "app-"+profile.Name), Created: true, Identity: hostmongo.ApplicationUserState{User: profile.User, AuthDB: "admin", UserID: fmt.Sprintf("%032x", i+1), OperationID: request.OperationID, State: "active", DocumentSHA256: strings.Repeat("b", 64), ObservedAt: now}, Standby: hostmongo.ApplicationUserState{User: profile.StandbyUser, AuthDB: "admin", UserID: fmt.Sprintf("%032x", i+100), OperationID: request.OperationID, State: "authorizationLocked", DocumentSHA256: strings.Repeat("c", 64), ObservedAt: now}, Proof: proof})
		}
		if publishAccess == nil {
			return nil, errors.New("access version provider missing")
		}
		if err := publishAccess(receipt); err != nil {
			return nil, err
		}
		return json.Marshal(receipt)
	case "backup":
		var permit hostoperation.PBMBackupPermit
		if json.Unmarshal(frame.Document, &permit) != nil {
			return nil, errors.New("backup permit")
		}
		oid := bson.NewObjectID()
		at, name := permit.ObservedAt.Unix(), "ctrldb-"+oid.Hex()
		raw, err := bson.Marshal(bson.D{{Key: "_id", Value: oid}, {Key: "cmd", Value: "backup"}, {Key: "backup", Value: bson.D{{Key: "type", Value: "logical"}, {Key: "base", Value: false}, {Key: "name", Value: name}, {Key: "compression", Value: "s2"}, {Key: "numParallelColls", Value: int32(1)}}}, {Key: "ts", Value: at}})
		if err != nil {
			return nil, err
		}
		return json.Marshal(hostmongo.BackupDispatchReceipt{Intent: hostmongo.BackupCommandIntent{Backup: hostmongo.BackupIdentity{Name: name, OperationID: oid.Hex()}, DocumentSHA256: backupHash(raw), ConfigurationSHA256: permit.Request.ConfigurationSHA256, Timestamp: at}, Dispatched: true, Acknowledged: true, ReadbackVerified: true})
	}
	return nil, errors.New("unknown protection command")
}
