// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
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
	"github.com/thelostorbital/ctrldb/internal/observation"
	"golang.org/x/crypto/ssh"
)

type growthResizeSDKFixture struct{ Target sdkDiskResizeTarget }

func growthControllerResizeReply(t *testing.T, s *storageFactorySDKState, raw []byte) any {
	t.Helper()
	var request sdkDiskResizeTarget
	if s.GrowthResize == nil || json.Unmarshal(raw, &request) != nil || slices.Contains(s.Events, "growth-resize") {
		t.Fatal("invalid or repeated growth resize")
	}
	// The Compute request names the disk by numeric ID and carries only the
	// new size; the reviewed name and old size are bound through the
	// provider's current disk below.
	want := s.GrowthResize.Target
	want.RequestID = request.RequestID
	target := request
	target.DiskName, target.OldSizeGiB = want.DiskName, want.OldSizeGiB
	if !target.valid() || target != want || request.DiskName != "" && request.DiskName != want.DiskName || request.OldSizeGiB != 0 && request.OldSizeGiB != want.OldSizeGiB {
		t.Fatal("foreign resize target")
	}
	path := filepath.Join(s.SDK, "responses", "compute_disks_describe_"+target.DiskID)
	diskRaw, err := os.ReadFile(path)
	var disk map[string]any
	if err != nil || json.Unmarshal(diskRaw, &disk) != nil || disk["id"] != target.DiskID || disk["name"] != target.DiskName || disk["sizeGb"] != strconv.FormatInt(target.OldSizeGiB, 10) {
		t.Fatal("resize original disk", err)
	}
	disk["sizeGb"] = strconv.FormatInt(target.NewSizeGiB, 10)
	scriptResponse(t, s.SDK, "compute_disks_describe_"+target.DiskID, string(growthSourceJSON(t, disk)), 0)
	zone := "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/zones/" + target.Zone
	stamp := s.now().Format(time.RFC3339Nano)
	op := map[string]any{"id": "3001", "name": "operation-growth", "kind": "compute#operation", "selfLink": zone + "/operations/operation-growth", "zone": zone, "targetId": target.DiskID, "targetLink": zone + "/disks/" + target.DiskName, "clientOperationId": target.RequestID, "user": target.Account, "operationType": "resize", "status": "DONE", "progress": 100, "insertTime": stamp, "startTime": stamp, "endTime": stamp}
	scriptResponse(t, s.SDK, "compute_operations_describe_operation-growth", string(growthSourceJSON(t, op)), 0)
	s.Events = append(s.Events, "growth-resize")
	return op
}

func growthControllerReleaseCheck(t *testing.T, s *storageFactorySDKState, r sdkDeploymentLockInsertTarget, record control.LockRecordV2) {
	t.Helper()
	if !slices.Contains(s.Events, "growth-resize") || slices.Contains(s.Events, "growth-release") {
		t.Fatal("premature or repeated release")
	}
	pinned := objectURL(r.Bucket, r.Object) + "#" + strconv.FormatUint(r.ExpectedGeneration, 10)
	raw, err := os.ReadFile(filepath.Join(s.SDK, "responses", "storage_cat_"+strings.ReplaceAll(pinned, "/", "_")))
	held, parseErr := control.ParseLockRecordV2(raw)
	if err != nil || parseErr != nil || held.State != control.LockStateHeld {
		t.Fatal("release without original owner")
	}
	expected, err := control.ReleasedLockRecordV2(held, record.CLIVersion)
	if err != nil || expected.RecordSHA256 != record.RecordSHA256 {
		t.Fatal("foreign release")
	}
}

func serveGrowthSDKHost(raw net.Conn, cfg *ssh.ServerConfig, f growthReviewFixtureInputs, pass int, request *hosttransport.VolumeGrowthRequest, fault string) error {
	defer func() { _ = raw.Close() }()
	_ = raw.SetDeadline(time.Now().Add(time.Minute))
	conn, channels, requests, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	go ssh.DiscardRequests(requests)
	incoming, ok := <-channels
	if !ok || incoming.ChannelType() != "session" {
		return errors.New("growth session")
	}
	ch, requests, err := incoming.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = ch.Close() }()
	exec, ok := <-requests
	var command struct{ Command string }
	if !ok || exec.Type != "exec" || ssh.Unmarshal(exec.Payload, &command) != nil {
		return errors.New("growth command")
	}
	_ = exec.Reply(true, nil)
	b := f.basis
	var response any
	if pass == 1 {
		expected := "/usr/bin/sudo -n -- " + b.source.inputs.StackDirectory + "/.release-" + b.source.inputs.Executor.BundleSHA256 + "/ctrldb-agent inspect-automation-quiescence --stack " + b.source.inputs.StackDirectory + " --session-key-sha256 " + b.boot.grant.SessionKeySHA256()
		if command.Command != expected {
			return errors.New("quiescence command")
		}
		// This command takes no input. The client closes command input after
		// it clears its setup deadline; replying and closing earlier ends the
		// tunnel process first, so a slow client finds its stream closed (a
		// real sshd keeps the connection until the client disconnects).
		if _, err := io.Copy(io.Discard, ch); err != nil {
			return err
		}
		now := time.Now().UTC()
		config := b.boot.grant.Configuration()
		response = hostoperation.AutomationQuiescenceObservation{Schema: "HostAutomationQuiescenceV1", AuthorizationSHA256: b.boot.grant.SHA256(), Control: config.Control, Resources: config.Resources, StorageConfigurationSHA256: b.boot.storage.SHA256(), RecordsSHA256: strings.Repeat("a", 64), ObservedAt: now, ValidUntil: now.Add(30 * time.Second)}
	} else {
		rawRequest, err := bufio.NewReader(io.LimitReader(ch, 8193)).ReadBytes('\n')
		var got hosttransport.VolumeGrowthRequest
		if err != nil || json.Unmarshal(rawRequest, &got) != nil {
			return errors.New("growth request")
		}
		if pass == 0 {
			if got.Schema != "HostVolumeGrowthRequestV1" || got.OperationID != f.operation || got.OriginalRequest != b.source.volume || got.OriginalReceipt != b.source.receipt || got.OldSizeBytes != b.source.data.SizeGiB<<30 || got.NewSizeBytes != f.next<<30 || !time.Now().Before(got.ExpiresAt) {
				return errors.New("foreign growth request")
			}
			*request = got
		} else if expected := *request; func() bool {
			// The filesystem step's own certificate (owner decision 2026-12-06)
			// changes only the request's expiry.
			expected.ExpiresAt = got.ExpiresAt
			return got != expected || !time.Now().Before(got.ExpiresAt)
		}() {
			return errors.New("changed growth request")
		}
		canonical, _ := json.Marshal(got)
		receipt := hosttransport.VolumeGrowthReceipt{Schema: "HostVolumeGrownV1", RequestSHA256: backupHash(canonical), FilesystemUUID: got.OriginalRequest.FilesystemUUID, Device: "8:16", MountID: "123", OldSizeBytes: got.OldSizeBytes, NewSizeBytes: got.NewSizeBytes, BlockSize: 4096, DataBlocks: got.NewSizeBytes / 4096}
		suffix := " grow -"
		if pass == 0 {
			suffix = " inspect -"
			receipt.Schema = "HostVolumeGrowthInspectedV1"
			receipt.DataBlocks = got.OldSizeBytes / 4096
		}
		if pass == 3 {
			grown, _ := json.Marshal(receipt)
			suffix = " verify " + backupHash(grown)
			receipt.Schema = "HostVolumeGrowthVerifiedV1"
		}
		if !strings.HasPrefix(command.Command, "/usr/bin/sudo -n -- /opt/") || !strings.Contains(command.Command, "/ctrldb-agent volume-growth ") || !strings.HasSuffix(command.Command, suffix) {
			return errors.New("unexpected growth mode")
		}
		if pass == 2 && fault == "growth-filesystem-uncertain" {
			return nil
		}
		response = receipt
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		return err
	}
	if _, err = ch.Write(append(encoded, '\n')); err != nil {
		return err
	}
	_, err = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
	return err
}

func TestDeploymentDiskGrowthCompleteThroughSDK(t *testing.T) {
	for _, fault := range []string{"none", "growth-resize-uncertain", "growth-filesystem-uncertain"} {
		t.Run(fault, func(t *testing.T) { runGrowthCompleteSDK(t, fault) })
	}
}

// A one-minute capacity observation must not make reviewed consent expire
// during the independent execution checks. Fresh admission still applies.
func TestDeploymentDiskGrowthSlowProviderThroughSDK(t *testing.T) {
	setProviderLatency(t, 250*time.Millisecond)
	runGrowthCompleteSDK(t, "none")
}

func runGrowthCompleteSDK(t *testing.T, fault string) {
	t.Helper()
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	f := growthReviewFixture(t)
	c, path := growthControllerStorageSDK(t, f)
	c.clock = time.Now
	// The production client's evidence lifetime.
	c.evidenceTTL = observation.MaxEvidenceLifetime
	workloadUsage := growthControllerCostSDK(t, f, path)
	growthControllerRecoverySDK(t, f, path)
	growthControllerProtectionSDK(t, f, path)
	growthControllerCapacitySDK(t, f, path)
	host := growthControllerCredentialSDK(t, f, path)
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("provider state", err)
	}
	s := f.basis.source
	state.RealClock = true
	state.Fault = fault
	state.GrowthResize = &growthResizeSDKFixture{Target: sdkDiskResizeTarget{Account: s.inputs.Account, Project: s.inputs.Project, Zone: s.host.Zone, DiskID: s.host.Data.ID, DiskName: s.host.Data.Name, OldSizeGiB: s.data.SizeGiB, NewSizeGiB: f.next}}
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(ed25519.PrivateKey(state.GrowthCredential.CA))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		cert, ok := key.(*ssh.Certificate)
		if !ok || meta.User() != "operator_example_invalid" || !bytes.Equal(cert.SignatureKey.Marshal(), ca.PublicKey().Marshal()) {
			return nil, errors.New("growth login refused")
		}
		return nil, (&ssh.CertChecker{}).CheckCert(meta.User(), cert)
	}}
	cfg.AddHostKey(host)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	if err := os.WriteFile(filepath.Join(state.SDK, "host-install-iap.json"), growthSourceJSON(t, hostInstallIAPFixture{listener.Addr().String(), s.host.Instance.Name}), 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		var request hosttransport.VolumeGrowthRequest
		passes := 4
		if fault == "growth-resize-uncertain" {
			passes = 2
		}
		if fault == "growth-filesystem-uncertain" {
			passes = 3
		}
		for pass := 0; pass < passes; pass++ {
			conn, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			if err := serveGrowthSDKHost(conn, cfg, f, pass, &request, fault); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		select {
		case err := <-done:
			if err != nil && (!errors.Is(err, net.ErrClosed) || !t.Failed()) {
				t.Error("SSH fixture", err)
			}
		case <-time.After(time.Second):
			t.Error("SSH fixture stalled")
		}
	})
	workload := growthSourceJSON(t, growthWorkloadInput{"DiskGrowthWorkloadInputV1", s.inputs.Account, s.inputs.Project, s.approval.Scope().OperationID, f.month, workloadUsage})
	if liveEmulationLatencyNanos.Load() > 0 {
		// At live speed growth also shares the project's real Troubleshooter
		// quota, which the composite fake lifts (live attempt 184), and needs
		// the production call timeout to wait for it.
		c.commandTimeout = defaultSDKCallTimeout
		unpaced := sharedTroubleshooterPacer
		sharedTroubleshooterPacer = &troubleshooterPacer{window: troubleshooterWindow, limit: troubleshooterWindowLimit}
		t.Cleanup(func() { sharedTroubleshooterPacer = unpaced })
	}
	reviewStarted := time.Now()
	proposal, err := c.ReviewDiskGrowth(context.Background(), DiskGrowthPreviewOptions{Directory: s.directory, Account: s.inputs.Account, Project: s.inputs.Project, ApplyOperationID: s.approval.Scope().OperationID, RecoveryOperationID: f.basis.recovery.review.OperationID, OperationID: f.operation, NewSizeGiB: f.next, WorkloadJSON: workload})
	if err != nil {
		diagnoseGrowthPreview(t, c, f, workloadUsage)
		t.Fatal("review", err)
	}
	digest, err := proposal.value.review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	approval, err := control.PrepareDiskGrowthApproval(proposal.JSON(), f.operation, s.inputs.Account, digest, proposal.value.review.Environment, c.clock().UTC())
	if err != nil {
		t.Fatal("approval", err)
	}
	holder := control.BootstrapHolderV1{Account: approval.Scope().Account, WorkstationID: "ws-" + strings.Repeat("3", 32), Hostname: "worker.example.invalid", PID: 4242, SessionID: strings.Repeat("1", 32)}
	t.Log("growth review elapsed:", time.Since(reviewStarted), "approval remaining:", time.Until(approval.ValidUntil()))
	result, err := c.GrowDeploymentDisk(context.Background(), DeploymentDiskGrowthOptions{Approval: approval, Directory: s.directory, CurrentForecast: proposal.CurrentForecastJSON(), IncrementForecast: proposal.IncrementForecastJSON(), Holder: holder, Version: "v0.0.0-test", Progress: func(stage string) { t.Log(stage) }})
	if fault == "none" && err != nil {
		t.Fatal("grow", err)
	}
	if fault != "none" && (err == nil || result.Released || result.FilesystemSHA256 != "") {
		t.Fatal("uncertain growth claimed completion")
	}
	if fault == "none" && (!result.Released || result.DiskID != s.host.Data.ID || result.NewSizeGiB != f.next || result.Receipt.Schema != "HostVolumeGrowthVerifiedV1" || result.ResizeSHA256 == "" || result.FilesystemSHA256 == "") {
		t.Fatal("missing verified completion")
	}
	if fault == "none" {
		checkGrowthOperationInspection(t, s.directory, approval, c.clock().UTC())
	}
	raw, err = os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("final state", err)
	}
	events := slices.DeleteFunc(slices.Clone(state.Events), func(event string) bool { return event == "renew" })
	wantEvents := []string{"growth-certificate", "growth-resize"}
	if fault != "growth-resize-uncertain" {
		wantEvents = append(wantEvents, "growth-filesystem-certificate")
	}
	if fault == "none" {
		wantEvents = append(wantEvents, "growth-release")
	}
	if !slices.Equal(events, wantEvents) {
		t.Fatal("unexpected writes", events)
	}
	if fault != "none" {
		journal := &deploymentWriteJournalFiles{directory: s.directory, prefix: "deployment-disk-growth-" + f.operation + "-resize"}
		required := []string{"dispatch", "response"}
		absent := []string{"submission", "verified"}
		if fault == "growth-filesystem-uncertain" {
			journal.prefix = "deployment-disk-growth-" + f.operation + "-filesystem"
			required = []string{"dispatch", "outcome"}
			absent = []string{"receipt", "readback", "verified"}
		}
		for _, kind := range required {
			data, err := os.ReadFile(journal.path(kind))
			if err != nil || !json.Valid(data) {
				t.Fatal("missing uncertain-stage evidence", kind, err)
			}
		}
		for _, kind := range absent {
			if _, err := os.Lstat(journal.path(kind)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("uncertain stage claimed success", kind, err)
			}
		}
		terminal := &deploymentWriteJournalFiles{directory: s.directory, prefix: "deployment-operation-" + f.operation}
		if _, err := os.Lstat(terminal.path("deployment-terminal-result")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("uncertain operation completed", err)
		}
		generation := state.Lock["generation"].(string)
		pinned := objectURL(state.Lock["bucket"].(string), state.Lock["name"].(string)) + "#" + generation
		heldRaw, err := os.ReadFile(filepath.Join(state.SDK, "responses", "storage_cat_"+strings.ReplaceAll(pinned, "/", "_")))
		held, parseErr := control.ParseLockRecordV2(heldRaw)
		if err != nil || parseErr != nil || held.State != control.LockStateHeld || held.OperationID != f.operation {
			t.Fatal("uncertain growth lost ownership evidence")
		}
	}
	replay, replayErr := c.GrowDeploymentDisk(context.Background(), DeploymentDiskGrowthOptions{Approval: approval, Directory: s.directory, CurrentForecast: proposal.CurrentForecastJSON(), IncrementForecast: proposal.IncrementForecastJSON(), Holder: holder, Version: "v0.0.0-test"})
	if replayErr == nil || replay.Released {
		t.Fatal("growth replay accepted")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, after) {
		t.Fatal("growth replay changed provider state")
	}
}
