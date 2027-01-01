// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"golang.org/x/crypto/ssh"
)

// The public controller must stop before monitoring, DR and closure when the
// enrolled host stops acknowledging ownership. Every earlier stage uses its
// ordinary SDK boundary and authenticated SSH; no admission is injected.
func TestApplyApprovedDeploymentHostDisconnectThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactoryWithApply(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll"}, verifyPublicApplyHostDisconnect)
}

func TestApplyApprovedDeploymentInitializedDisconnectThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactoryWithApply(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll"}, func(t *testing.T, f deploymentApplySDKFixture) {
		verifyPublicApplyDisconnect(t, f, true)
	})
}

func verifyPublicApplyHostDisconnect(t *testing.T, f deploymentApplySDKFixture) {
	t.Helper()
	verifyPublicApplyDisconnect(t, f, false)
}

// publicApplyHangGuard bounds one public apply in these fixtures. It is a test
// hang guard only; a live-timings test raises it to its plan's budget.
var publicApplyHangGuard = raceSlowdown * 12 * time.Minute

// publicApplyStageHook, when set, sees each apply stage as it starts (a
// live-timings test switches provider speed there).
var publicApplyStageHook func(stage string)

type deploymentApplySessionPeer func(net.Conn, *ssh.ServerConfig, hostoperation.SessionEnrollmentInput) error

func runPublicApplyHostFixture(t *testing.T, f deploymentApplySDKFixture, peer deploymentApplySessionPeer, beforeSession func()) (DeploymentApplyResult, []string, error) {
	t.Helper()
	scriptResponse(t, f.State.SDK, "secrets_list", "[]", 0)
	inputs, err := f.Plan.HostBootstrap(time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(ed25519.PrivateKey(f.State.Installation.LoginCA))
	if err != nil {
		t.Fatal(err)
	}
	server := &ssh.ServerConfig{PublicKeyCallback: func(metadata ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		cert, ok := key.(*ssh.Certificate)
		if !ok || metadata.User() != "operator_example_invalid" || !bytes.Equal(cert.SignatureKey.Marshal(), ca.PublicKey().Marshal()) {
			return nil, errors.New("fixture rejected login")
		}
		checker := ssh.CertChecker{}
		return nil, checker.CheckCert(metadata.User(), cert)
	}}
	server.AddHostKey(host)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	iap, _ := json.Marshal(hostInstallIAPFixture{listener.Addr().String(), inputs.Instance})
	if err := os.WriteFile(filepath.Join(f.State.SDK, "host-install-iap.json"), iap, 0600); err != nil {
		t.Fatal(err)
	}
	var reached []string
	var served chan error
	f.Options.Progress = func(stage string) {
		reached = append(reached, stage)
		t.Log(stage)
		if publicApplyStageHook != nil {
			publicApplyStageHook(stage)
		}
		if stage == "initialization, protection and activation" && beforeSession != nil {
			beforeSession()
		}
		if stage != "signed host installation" && stage != "protected backup storage" {
			return
		}
		// Publish the first-boot key only after the original VM exists. This is
		// provider read data, checked by the production bootstrap identity parser.
		unlock, err := lockStorageFactoryState(f.Path)
		if err != nil {
			t.Fatal(err)
		}
		raw, readErr := os.ReadFile(f.Path)
		unlock()
		var state storageFactorySDKState
		if readErr != nil || json.Unmarshal(raw, &state) != nil || state.Instance == nil {
			t.Fatal("original VM missing", readErr)
		}
		if stage == "protected backup storage" {
			for _, group := range []string{"keys", "values"} {
				scriptProjected(t, state.SDK, "resource-manager_tags_"+group+"_list", backupTagListFormat, "[]")
			}
			scriptResponse(t, state.SDK, "iam_policies_list", "{}", 0)
			requests, err := f.Plan.BackupStorageRequests(time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range requests {
				if r.Collection == "tagBindings" {
					var body provision.BackupTagBindingBody
					if json.Unmarshal(r.Body, &body) != nil {
						t.Fatal("tag binding fixture")
					}
					scriptParentResponse(t, state.SDK, "resource-manager_tags_bindings_list", body.Parent, "[]")
				}
			}
			for _, kind := range []string{"host-identity", "transfer-identity"} {
				identity := state.Identities[kind]
				raw, _ := json.Marshal(identity.IAMServiceAccountObservation)
				scriptResponse(t, state.SDK, "iam_service-accounts_describe_"+identity.Email, string(raw), 0)
			}
			return
		}
		id, ok := state.Instance["id"].(string)
		if !ok || id == "" || state.Instance["name"] != inputs.Instance {
			t.Fatal("original VM identity")
		}
		record, _ := json.Marshal(struct {
			Schema     string `json:"schema"`
			InstanceID string `json:"instanceId"`
			Nonce      string `json:"nonce"`
			PublicKey  string `json:"publicKey"`
		}{"BootstrapHostKeyV1", id, inputs.Nonce, string(ssh.MarshalAuthorizedKey(host.PublicKey()))})
		contents := string(record) + "\n"
		serial, _ := json.Marshal(bootstrapSerialWire{contents, "0", strconv.Itoa(len(contents))})
		scriptResponse(t, state.SDK, "compute_instances_get-serial-port-output_"+id, string(serial), 0)
		instance, _ := json.Marshal(bootstrapInstanceWire{id, inputs.Instance, state.Instance["creationTimestamp"].(string), "RUNNING"})
		projection := "--format=json(id,name,creationTimestamp,status)"
		scriptResponse(t, state.SDK, "compute_instances_describe_"+id+"."+backupHash([]byte(projection)), string(instance), 0)
		guest := hosttransport.GuestIdentity{Schema: "HostGuestIdentityV1", Project: inputs.Project, Zone: "projects/12345/zones/" + inputs.Zone, InstanceID: id, Instance: inputs.Instance, Hostname: inputs.Instance + "." + inputs.Zone + ".c." + inputs.Project + ".internal"}
		// The requested private address comes from the approved instance body.
		nic := state.Instance["networkInterfaces"].([]any)[0].(map[string]any)
		guest.PrivateAddress = nic["networkIP"].(string)
		served = make(chan error, 1)
		go func() {
			served <- servePublicApplyHost(listener, server, state.Installation, guest, peer)
		}()
	}
	// Test hang guard only; the apply's own leases and evidence windows are
	// unchanged. Race builds scale it (raceSlowdown).
	ctx, cancel := context.WithTimeout(context.Background(), publicApplyHangGuard)
	defer cancel()
	result, applyErr := f.Client.ApplyApprovedDeployment(ctx, f.Options)
	if applyErr != nil {
		// Report only existing fixed-stage diagnostics, never journal payloads.
		t.Logf("apply ownership failure stage=%q parent=%v", hostoperation.OwnershipFailureStage(applyErr), ctx.Err())
		journal := &deploymentWriteJournalFiles{directory: f.Options.Directory, prefix: "deployment-host-session-" + f.Options.Approval.Scope().OperationID}
		var outcome struct {
			Schema   string
			Progress control.DeploymentHostSessionProgress
		}
		if raw, err := os.ReadFile(journal.path("outcome")); err == nil && json.Unmarshal(raw, &outcome) == nil && outcome.Schema == "DeploymentHostSessionOutcomeV1" {
			t.Logf("apply session progress: %+v", outcome.Progress)
		}
	}
	_ = listener.Close()
	if served == nil {
		t.Fatal("apply stopped before SSH", reached, applyErr)
	}
	select {
	case err := <-served:
		// A refused recovery copy stops before the next host session.
		if stopped := errors.Is(applyErr, errRecoveryCopy) && errors.Is(err, net.ErrClosed); err != nil && !stopped {
			t.Fatal("host peer", err, "apply", applyErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("host peer did not finish")
	}
	return result, reached, applyErr
}

func verifyPublicApplyDisconnect(t *testing.T, f deploymentApplySDKFixture, initialized bool) {
	t.Helper()
	result, reached, applyErr := runPublicApplyHostFixture(t, f, func(conn net.Conn, server *ssh.ServerConfig, enrollment hostoperation.SessionEnrollmentInput) error {
		return serveHostSessionWithInitialization(conn, server, enrollment.RunnerInput, ed25519.PublicKey(enrollment.PublicKey), 2, initialized)
	}, nil)
	verifyPublicApplyStopped(t, f, result, reached, applyErr, control.DeploymentHostSessionProgress{AdmissionDispatched: true, ClaimRecorded: true, Initialized: initialized})
}

func verifyPublicApplyStopped(t *testing.T, f deploymentApplySDKFixture, result DeploymentApplyResult, reached []string, applyErr error, progress control.DeploymentHostSessionProgress) {
	t.Helper()
	want := []string{"control storage", "environment ownership", "network, router, address and identities", "administrative firewall", "boot and data disks", "private VM", "host resource access", "signed host installation", "data volume", "host runtime", "credential escrow", "protected backup storage", "host metric grant", "controller enrollment"}
	stoppedAt := "initialization, protection and activation"
	if progress.Activated {
		want = append(want, stoppedAt)
		stoppedAt = "host metrics and alert policies"
	}
	if applyErr == nil || !strings.Contains(applyErr.Error(), stoppedAt) || !slices.Equal(result.Completed, want) || !slices.Equal(reached, append(slices.Clone(want), stoppedAt)) {
		t.Fatal("unexpected apply boundary", result.Completed, reached, applyErr)
	}
	if result.Completion != nil || result.Monitoring != nil || result.DRTransfer != nil || result.ApplicationFirewall != nil {
		t.Fatal("failed apply claimed later stages")
	}
	raw, err := os.ReadFile(f.Path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("provider readback", err)
	}
	operation := f.Options.Approval.Scope().OperationID
	generation, ok := state.Lock["generation"].(string)
	if !ok || !slices.Contains(state.Events, "session-certificate") {
		t.Fatal("missing original lock or session", state.Events)
	}
	pinned := objectURL(state.Lock["bucket"].(string), state.Lock["name"].(string)) + "#" + generation
	heldRaw, err := os.ReadFile(filepath.Join(state.SDK, "responses", "storage_cat_"+strings.ReplaceAll(pinned, "/", "_")))
	held, parseErr := control.ParseLockRecordV2(heldRaw)
	if err != nil || parseErr != nil || held.State != control.LockStateHeld || held.OperationID != operation {
		t.Fatal("failed apply lost original ownership", err, parseErr)
	}

	for _, name := range []string{"deployment-host-session-" + operation + ".intent.json", "deployment-host-session-" + operation + ".outcome.json", "host-admission-" + operation + ".intent.json", "host-admission-" + operation + ".result.json", "host-admission-" + operation + ".ownership.00000000000000000002.result.json"} {
		if info, err := os.Stat(filepath.Join(f.Options.Directory.Path(), name)); err != nil || info.Size() == 0 {
			t.Fatal("missing durable failure record", name, err)
		}
	}
	journal := &deploymentWriteJournalFiles{directory: f.Options.Directory, prefix: "deployment-host-session-" + operation}
	outcomeRaw, err := os.ReadFile(journal.path("outcome"))
	var outcome struct {
		Schema   string
		Progress control.DeploymentHostSessionProgress
		Verified map[string][]byte
	}
	if err != nil || json.Unmarshal(outcomeRaw, &outcome) != nil || outcome.Schema != "DeploymentHostSessionOutcomeV1" {
		t.Fatal("invalid disconnect outcome", err)
	}
	if !progress.Activated && outcome.Progress.OwnershipFailure == "" {
		t.Fatal("ownership failure lost its local stage")
	}
	if outcome.Progress.OwnershipFailure != "" && !strings.HasPrefix(outcome.Progress.SessionEnd, "session-") {
		t.Fatal("failed session lost which side ended it", outcome.Progress)
	}
	milestones := outcome.Progress
	milestones.OwnershipFailure, milestones.ObservationFailure = "", ""
	milestones.SessionEnd, milestones.TunnelExit = "", ""
	milestones.ProviderAdmissionFailure, milestones.ProtectionObservationFailure = "", ""
	if milestones != progress {
		t.Fatal("disconnect outcome lost partial progress", outcome.Progress)
	}
	escrowCount := 0
	for _, step := range hostoperation.EscrowSteps() {
		if len(outcome.Verified["escrow."+step]) == 0 {
			break
		}
		escrowCount++
	}
	storageCount := 0
	for _, step := range hostoperation.PBMStorageSteps() {
		if len(outcome.Verified["storage."+step]) == 0 {
			break
		}
		storageCount++
	}
	if progress.ProtectionCompleted >= 2 && storageCount != len(hostoperation.PBMStorageSteps()) || progress.ProtectionCompleted < 2 && storageCount == len(hostoperation.PBMStorageSteps()) {
		t.Fatal("disconnect outcome lost storage step progress", outcome.Progress, storageCount)
	}
	if progress.ProtectionCompleted > 0 && escrowCount != 5 || progress.ProtectionCompleted == 0 && escrowCount == 5 || len(outcome.Verified) != escrowCount+storageCount+max(0, progress.ProtectionCompleted-1) {
		t.Fatal("disconnect outcome lost escrow step progress", outcome.Progress, escrowCount)
	}
	for _, kind := range hostoperation.ProtectionKinds()[:progress.ProtectionCompleted] {
		if kind != "escrow" && len(outcome.Verified[kind]) == 0 {
			t.Fatal("verified protection receipt missing", kind)
		}
	}
	initializedPath := filepath.Join(f.Options.Directory.Path(), "host-admission-"+operation+".initialized.json")
	milestoneRaw, milestoneErr := os.ReadFile(initializedPath)
	if progress.Initialized {
		var milestone struct {
			Schema string                        `json:"schema"`
			Frame  hostoperation.ControllerFrame `json:"frame"`
		}
		if milestoneErr != nil || json.Unmarshal(milestoneRaw, &milestone) != nil || milestone.Schema != "DeploymentHostMilestoneV1" || milestone.Frame.Kind != "initialized" || len(milestone.Frame.Document) == 0 {
			t.Fatal("initialization milestone missing", milestoneErr)
		}
	} else if !errors.Is(milestoneErr, os.ErrNotExist) {
		t.Fatal("uninitialized host left initialization evidence", milestoneErr)
	}
	terminal := &deploymentWriteJournalFiles{directory: f.Options.Directory, prefix: "deployment-storage-admission-" + operation}
	if _, err := os.Stat(terminal.path("deployment-terminal-result")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed apply wrote terminal completion", err)
	}
	// A second public apply with the same approval cannot reuse the partial
	// environment or dispatch another write.
	again, replayErr := f.Client.ApplyApprovedDeployment(context.Background(), f.Options)
	after, err := os.ReadFile(f.Path)
	if replayErr == nil || len(again.Completed) != 0 || err != nil || !bytes.Equal(raw, after) {
		t.Fatal("failed apply replay changed provider", replayErr, err)
	}
}

func servePublicApplyHost(listener net.Listener, server *ssh.ServerConfig, artifacts *deploymentHostFixture, guest hosttransport.GuestIdentity, peer deploymentApplySessionPeer) error {
	var installation hosttransport.BootstrapReceipt
	var volume hosttransport.VolumeReceipt
	var runtime hostoperation.RuntimeTransferReceipt
	var enrollment hostoperation.SessionEnrollmentInput
	var enrollmentReceipt hostoperation.SessionEnrollmentReceipt
	volumeRequests := make(chan hosttransport.VolumeRequest, 2)
	runtimeRequests := make(chan hostoperation.RuntimeTransferRequest, 2)
	runnerInputs := make(chan hostoperation.RunnerInput, 1)
	if err := serveHostProbe(listener); err != nil {
		return fmt.Errorf("session 0: %w", err)
	}
	for pass := 0; pass < 10; pass++ {
		conn, err := listener.Accept()
		if err != nil {
			return fmt.Errorf("session %d: %w", pass, err)
		}
		switch {
		case pass < 2:
			err = serveHostInstallation(conn, server, artifacts, pass, &installation)
		case pass < 4:
			err = serveHostVolume(conn, server, pass-2, false, volumeRequests, &volume)
		case pass < 6:
			err = serveHostRuntime(conn, server, pass-4, false, &runtime, runtimeRequests)
		case pass < 9:
			err = serveHostEnrollment(conn, server, pass-6, false, guest, &enrollment, &enrollmentReceipt, runnerInputs)
		default:
			err = peer(conn, server, enrollment)
		}
		if err != nil {
			return fmt.Errorf("session %d: %w", pass, err)
		}
	}
	return nil
}
