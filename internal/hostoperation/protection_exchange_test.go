// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

type protectionExchangeAuthority struct {
	*ownershipExchangeAuthority
	continuity                        *controllerContinuity
	fault                             string
	issuedKinds, beforeKinds, results []string
	observations                      int
}

func (a *protectionExchangeAuthority) RecordOwnership(_ context.Context, _ ControllerOwnershipAcknowledgement) error {
	a.recorded++
	if len(a.results) == 3 && (a.fault != "observations" || a.observations == 7) {
		a.cancel()
	}
	return nil
}
func (a *protectionExchangeAuthority) ObserveHostFrame(_ context.Context, f ControllerFrame) error {
	if f.Kind == "backup-observation" {
		a.observations++
	}
	if f.Kind == "protection-result" {
		var p protectionResultEvent
		if json.Unmarshal(f.Document, &p) != nil {
			return errControllerChannel
		}
		a.results = append(a.results, p.Kind)
	}
	f.Document[0] ^= 1 // controller must retain its own immutable event bytes
	return nil
}
func (a *protectionExchangeAuthority) IssueProtection(ctx context.Context, kind string) ([]byte, []byte, error) {
	a.issuedKinds = append(a.issuedKinds, kind)
	if a.fault == "stalled-issuer" {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	c := a.continuity
	r := c.admission.Request
	now := time.Now().UTC()
	until := now.Add(20 * time.Second)
	if r.ExpiresAt.Before(until) {
		until = r.ExpiresAt
	}
	if a.fault == "expired" {
		until = now.Add(-time.Second)
	}
	var permit any
	if kind == "escrow" {
		desired, err := host.RenderProvisionedEscrow(c.input.configuration)
		if err != nil {
			return nil, nil, err
		}
		configHash := desired.SHA256()
		if a.fault == "wrong-config" {
			configHash = strings.Repeat("0", 64)
		}
		permit = EscrowProtectionPermit{Schema: "HostEscrowProtectionV1", ClaimSHA256: c.claim, ManifestSHA256: r.ManifestSHA256, ConfigurationSHA256: configHash, ProtectionSHA256: strings.Repeat("c", 64), ProjectNumber: "12345", ObservedAt: now, ValidUntil: until}
	} else {
		desired, err := host.RenderProvisionedPBMStorage(c.input.configuration)
		if err != nil {
			return nil, nil, err
		}
		permit = PBMStorageProtectionPermit{Schema: "HostPBMStorageProtectionV1", Request: PBMStorageProtectionRequest{ClaimSHA256: c.claim, ContainerID: c.container, ManifestSHA256: r.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), Project: r.Project, Zone: r.Zone, InstanceID: r.InstanceID, ExpiresAt: r.ExpiresAt}, ProtectionSHA256: strings.Repeat("c", 64), ObservedAt: now, ValidUntil: until}
	}
	if kind == "backup" {
		desired, err := host.RenderProvisionedPBMStorage(c.input.configuration)
		if err != nil {
			return nil, nil, err
		}
		o := c.storageReceipt.Observed
		permit = PBMBackupPermit{Schema: "HostPBMBackupProtectionV1", Request: PBMStorageProtectionRequest{ClaimSHA256: c.claim, ContainerID: c.container, ManifestSHA256: r.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), Project: r.Project, Zone: r.Zone, InstanceID: r.InstanceID, ExpiresAt: r.ExpiresAt}, StorageConfigID: o.ConfigID, StorageDocumentSHA256: o.DocumentSHA256, StorageEpoch: o.Epoch, ProtectionSHA256: strings.Repeat("c", 64), BudgetSHA256: strings.Repeat("d", 64), ObservedAt: now, ValidUntil: until}
	}
	if kind == "backup" && a.fault == "backup-storage" {
		p := permit.(PBMBackupPermit)
		p.StorageConfigID = strings.Repeat("2", 24)
		permit = p
	}
	document, err := json.Marshal(permit)
	if err != nil {
		return nil, nil, err
	}
	signature := ed25519.Sign(a.key, document)
	if a.fault == "signature" {
		signature[0] ^= 1
	}
	return document, signature, nil
}
func (a *protectionExchangeAuthority) BeforeProtection(_ context.Context, kind string, document, signature []byte) error {
	a.beforeKinds = append(a.beforeKinds, kind)
	if a.fault == "intent-denied" {
		return errors.New("no durable protection intent")
	}
	document[0] ^= 1
	signature[0] ^= 1
	return nil
}
func protectionPeer(server net.Conn, c *controllerContinuity, fault string, commands chan<- string, timeout time.Duration) {
	defer func() { _ = server.Close() }()
	_ = server.SetDeadline(time.Now().Add(timeout))
	initialized, pending := false, false
	var escrowReceipt json.RawMessage
	for {
		frame, err := readControllerFrame(server)
		if err != nil {
			return
		}
		switch frame.Kind {
		case "ownership":
			var p ControllerOwnershipProof
			if json.Unmarshal(frame.Document, &p) != nil {
				return
			}
			sum := sha256.Sum256(frame.Document)
			ack := ControllerOwnershipAcknowledgement{"HostControllerOwnershipRecordedV1", c.claim, p.Sequence, hex.EncodeToString(sum[:])}
			if writeControllerFrame(server, "ownership-recorded", ack) != nil {
				return
			}
			if !initialized {
				initialized = true
				now := time.Now().UTC()
				at := now.Add(-2 * time.Second)
				first := hostmongo.Snapshot{ReplicaSet: c.admission.Request.ReplicaSet, Node: c.admission.Request.MemberDNS + ":27017", RegistryID: strings.Repeat("1", 24), PBMVersion: "2.15.0", MongoVersion: "8.0.32", Heartbeat: hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: 1}, ClusterTime: hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: 1}, ObservedAt: at}
				second := first
				second.ObservedAt = at.Add(time.Second)
				second.Heartbeat.Increment++
				second.ClusterTime = second.Heartbeat
				event := initializationEvent{Schema: "HostControllerInitializationV1", Heartbeat: PBMHeartbeatReceipt{Schema: "HostPBMHeartbeatV1", ClaimSHA256: c.claim, ContainerID: strings.Repeat("a", 64), First: first, Second: second, VerifiedAt: now}}
				if writeControllerFrame(server, "initialized", event) != nil {
					return
				}
				if writeControllerFrame(server, "protection-ready", struct {
					Schema      string `json:"schema"`
					ClaimSHA256 string `json:"claimSHA256"`
				}{"HostControllerProtectionReadyV1", c.claim}) != nil {
					return
				}
			}
			if pending {
				pending = false
				kind := "escrow"
				if fault == "wrong-result" {
					kind = "storage"
				}
				result := protectionResultEvent{"HostControllerProtectionResultV1", kind, escrowReceipt, fault != "failed-result", false}
				if writeControllerFrame(server, "protection-result", result) != nil {
					return
				}
			}
		case "escrow":
			commands <- frame.Kind
			var permit EscrowProtectionPermit
			if json.Unmarshal(frame.Document, &permit) != nil {
				return
			}
			desired, err := host.RenderProvisionedEscrow(c.input.configuration)
			if err != nil {
				return
			}
			receipt := testEscrowReceipt(permit, desired, time.Now().UTC())
			if fault == "foreign-receipt" {
				receipt.ClaimSHA256 = strings.Repeat("0", 64)
			}
			if fault == "failed-result" {
				receipt.Complete = false
				receipt.Versions = receipt.Versions[:1]
			}
			escrowReceipt, _ = json.Marshal(receipt)
			pending = true
		case "storage":
			commands <- frame.Kind
			var permit PBMStorageProtectionPermit
			if json.Unmarshal(frame.Document, &permit) != nil {
				return
			}
			receipt, _ := json.Marshal(testStorageReceipt(permit, time.Now().UTC()))
			if writeControllerFrame(server, "protection-result", protectionResultEvent{"HostControllerProtectionResultV1", "storage", receipt, true, false}) != nil {
				return
			}
		case "backup":
			commands <- frame.Kind
			var permit PBMBackupPermit
			if json.Unmarshal(frame.Document, &permit) != nil {
				return
			}
			r := testBackupReceipt(permit)
			if fault == "backup-partial" {
				r.Acknowledged = false
				r.ReadbackVerified = false
			}
			if fault == "backup-corrupt" {
				r.Intent.DocumentSHA256 = strings.Repeat("0", 64)
			}
			receipt, _ := json.Marshal(r)
			if writeControllerFrame(server, "protection-result", protectionResultEvent{"HostControllerProtectionResultV1", "backup", receipt, fault != "backup-partial", false}) != nil {
				return
			}
			if fault == "observations" {
				for i, status := range []string{"not-observed", "running", "done"} {
					report := backupProgressReport(c.claim, r, uint64(i+1), status, time.Now().UTC())
					if writeControllerFrame(server, "backup-observation", report) != nil {
						return
					}
				}
				report := backupCompleteReport(c.claim, r, 4, time.Now().UTC())
				if writeControllerFrame(server, "backup-observation", report) != nil {
					return
				}
				for i, found := range []bool{false, true} {
					bridge := backupBridgeReport(c.claim, *report.Completion, uint64(5+i), found, time.Now().UTC(), c.admission.Request.ReplicaSet)
					if writeControllerFrame(server, "backup-observation", bridge) != nil {
						return
					}
				}
				window := backupWindowReport(c.claim, *report.Completion, 7, time.Now().UTC(), c.admission.Request.ReplicaSet)
				if writeControllerFrame(server, "backup-observation", window) != nil {
					return
				}

			}
		default:
			return
		}
	}
}
func protectionInputFixture(t *testing.T) (ValidatedRunnerInput, RunnerInput, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	_, raw, _, _, _ := enrollmentFixture(t)
	var outer SessionEnrollmentInput
	var runner RunnerInput
	if json.Unmarshal(raw, &outer) != nil || json.Unmarshal(outer.RunnerInput, &runner) != nil {
		t.Fatal("fixture")
	}
	var manifest map[string]any
	if json.Unmarshal(runner.Manifest, &manifest) != nil {
		t.Fatal("manifest fixture")
	}
	manifest["spec"].(map[string]any)["host"].(map[string]any)["secretsEscrow"].(map[string]any)["secretPrefix"] = "ctrldb-staging-escrow-"
	manifest["spec"].(map[string]any)["pbm"].(map[string]any)["backup"].(map[string]any)["parallelCollections"] = 1
	manifestBytes, _ := json.Marshal(manifest)
	doc, err := config.DecodeManifest(manifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	configuration, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	runner.Manifest = doc.JSON()
	runner.Request.ManifestSHA256 = configuration.Revision()
	if _, err := host.RenderProvisionedEscrow(configuration); err != nil {
		t.Fatal(err)
	}
	if _, err := host.RenderProvisionedPBMStorage(configuration); err != nil {
		t.Fatal(err)
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(public)
	pin := hex.EncodeToString(sum[:])
	runner.Request.EscrowControllerKeySHA256 = pin
	runner.Request.PBMControllerKeySHA256 = pin
	raw, _ = json.Marshal(runner)
	input, err := ParseRunnerInput(raw, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	return input, runner, public, key
}

func TestProtectionCommandsAreSerializedWhileOwnershipContinues(t *testing.T) {
	input, runner, public, key := protectionInputFixture(t)
	for _, fault := range []string{"valid", "observations", "wrong-config", "signature", "expired", "intent-denied", "stalled-issuer", "wrong-result", "failed-result", "foreign-receipt", "backup-storage", "backup-partial", "backup-corrupt"} {
		t.Run(fault, func(t *testing.T) {
			server, client := net.Pipe()
			commands := make(chan string, 4)
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			request := runner.Request
			request.CASHA256 = strings.Repeat("a", 64)
			now := time.Now().UTC()
			c := &controllerContinuity{stream: client, key: public, input: input, claim: strings.Repeat("d", 64), admission: InitializationAdmission{Schema: "HostInitializationAdmissionV1", Request: request, OwnershipSHA256: strings.Repeat("e", 64), ObservedAt: now.Add(-5 * time.Second), ValidUntil: now.Add(20 * time.Second)}}
			a := &protectionExchangeAuthority{ownershipExchangeAuthority: &ownershipExchangeAuthority{key: key, cancel: cancel}, continuity: c, fault: fault}
			done := make(chan struct{})
			go func() { defer close(done); protectionPeer(server, c, fault, commands, 8*time.Second) }()
			out := AdmissionExchangeOutcome{continuity: c}
			if out.MaintainOwnership(ctx, a) == nil {
				t.Fatal("protection exchange claimed completion")
			}
			<-done
			close(commands)
			var sent []string
			for kind := range commands {
				sent = append(sent, kind)
			}
			if fault == "valid" || fault == "observations" {
				if fault == "observations" && (!c.backupState.Complete() || !c.backupState.BridgeObserved() || !c.backupState.WindowObserved() || a.observations != 7) {
					t.Fatal("backup observations not accepted", a.observations)
				}
				if !slices.Equal(sent, []string{"escrow", "storage", "backup"}) || !slices.Equal(a.results, sent) || a.recorded < 3 || c.protectionCompleted != 3 {
					t.Fatalf("missing sequential dispatch or continued ownership: %v %v %d %d", sent, a.results, a.recorded, c.protectionCompleted)
				}
			} else if strings.HasPrefix(fault, "backup-") {
				expected := []string{"escrow", "storage", "backup"}
				if fault == "backup-storage" {
					expected = expected[:2]
				}
				if !slices.Equal(sent, expected) || c.protectionCompleted != 2 {
					t.Fatal("backup failure dispatched or advanced", sent, c.protectionCompleted)
				}
				resultCount := 2
				if fault == "backup-partial" {
					resultCount = 3
				}
				if len(a.results) != resultCount {
					t.Fatal("partial evidence lost or corrupt receipt persisted", a.results)
				}
			} else if fault == "wrong-result" || fault == "failed-result" || fault == "foreign-receipt" {
				if !slices.Equal(sent, []string{"escrow"}) || a.recorded < 2 {
					t.Fatal("failed escrow retried or ownership stalled", sent, a.recorded)
				}
				if fault == "foreign-receipt" && len(a.results) != 0 {
					t.Fatal("foreign receipt reached persistence")
				}
				if fault == "failed-result" && !slices.Equal(a.results, []string{"escrow"}) {
					t.Fatal("partial failure evidence lost")
				}
			} else if len(sent) != 0 {
				t.Fatal("invalid protection permit dispatched", sent)
			}
		})
	}
}

func TestProtectionResultRejectsUnknownPendingKind(t *testing.T) {
	c := &controllerContinuity{protectionPending: "unknown"}
	raw, err := json.Marshal(protectionResultEvent{"HostControllerProtectionResultV1", "unknown", json.RawMessage(`{}`), true, false})
	if err != nil {
		t.Fatal(err)
	}
	if c.reviewProtectionEvent(ControllerFrame{Kind: "protection-result", Document: raw}) != errControllerChannel {
		t.Fatal("unknown command result accepted")
	}
}
