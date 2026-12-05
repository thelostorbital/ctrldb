// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"golang.org/x/crypto/ssh"
)

func TestApprovedHostVolumeThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume"})
}

func TestApprovedHostVolumeUncertainThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-uncertain"})
}

func TestApprovedHostVolumeReadbackFailureThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-readback-invalid"})
}

func verifyConnectedHostVolume(t *testing.T, result *approvedDeploymentPrerequisites, state *storageFactorySDKState, path string, config *ssh.ServerConfig) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	inputs, err := result.provider.plan.HostBootstrap(time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	fixture, _ := json.Marshal(hostInstallIAPFixture{listener.Addr().String(), inputs.Instance})
	if err := os.WriteFile(filepath.Join(state.SDK, "host-install-iap.json"), fixture, 0600); err != nil {
		t.Fatal(err)
	}
	uncertain := state.Fault == "network-instance-access-install-volume-uncertain"
	failedReadback := state.Fault == "network-instance-access-install-volume-readback-invalid"
	done := make(chan error, 1)
	requests := make(chan hosttransport.VolumeRequest, 2)
	go func() {
		var receipt hosttransport.VolumeReceipt
		for pass := 0; pass < 2; pass++ {
			conn, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			err = serveHostVolume(conn, config, pass, uncertain, requests, &receipt, failedReadback)
			if err != nil || uncertain {
				done <- err
				return
			}
		}
		done <- nil
	}()
	raw, prepareErr := result.prepareVolume(context.Background())
	_ = listener.Close()
	select {
	case serverErr := <-done:
		if serverErr != nil && prepareErr == nil {
			t.Fatal(serverErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("volume SSH fixture did not finish")
	}
	s := result.provider.hostVolume
	if s == nil || s.access.journal == nil {
		t.Fatal("missing volume attempt", prepareErr)
	}
	if prepareErr != nil && !uncertain && !failedReadback {
		var stages []string
		for kind := range s.access.journal.records {
			stages = append(stages, kind)
		}
		slices.Sort(stages)
		t.Fatal("volume preparation", prepareErr, "stages", stages)
	}
	if (prepareErr != nil) != (uncertain || failedReadback) || !s.outcome.DispatchAttempted {
		t.Fatal("volume dispatch/outcome", prepareErr)
	}
	var sent hosttransport.VolumeRequest
	select {
	case sent = <-requests:
	default:
		t.Fatal("volume dispatch was not reached")
	}
	if sent != s.request {
		t.Fatal("volume request changed in transport")
	}
	if sent.DiskID != result.provider.instanceTarget.DataDiskID || sent.InstanceID != result.provider.instanceObservation.identity.ID || sent.DeviceName != inputs.DataDevice || sent.MountPoint != inputs.DataMount || sent.SizeBytes != inputs.DataSizeGiB<<30 {
		t.Fatal("formatting scope differs from original approved attachment")
	}
	if uncertain {
		if len(result.HostVolume) != 0 || s.outcome.Receipt != nil || len(s.access.journal.records["verified"].data) != 0 || len(s.access.journal.records["dispatch"].data) == 0 {
			t.Fatal("uncertain format claimed completion or lost dispatch")
		}
		var failure hosttransport.SessionFailureEvidence
		if json.Unmarshal(s.access.journal.records["transport-failure"].data, &failure) != nil || failure.Stage != "volume-json" {
			t.Fatal("uncertain preparation lost safe transport diagnostic", failure)
		}
	} else if failedReadback {
		var readback struct {
			Verification hosttransport.VolumeReceipt
			Succeeded    bool
			Failure      *hosttransport.SessionFailureEvidence
		}
		data := s.access.journal.records["readback"].data
		if json.Unmarshal(data, &readback) != nil || readback.Succeeded || readback.Verification != (hosttransport.VolumeReceipt{}) || readback.Failure == nil || readback.Failure.Stage != "volume-json" {
			t.Fatal("failed readback lost diagnostic or claimed evidence", readback)
		}
		if s.outcome.Receipt == nil || len(s.access.journal.records["receipt"].data) == 0 || len(s.access.journal.records["verified"].data) != 0 || len(result.HostVolume) != 0 || !result.provider.failed {
			t.Fatal("failed readback lost original receipt or advanced completion")
		}
		for _, record := range s.access.journal.records {
			if bytes.Contains(record.data, []byte("SYNTHETIC_REMOTE_SECRET")) {
				t.Fatal("remote diagnostic leaked to journal")
			}
		}
		if strings.Contains(prepareErr.Error(), "SYNTHETIC_REMOTE_SECRET") || <-requests != sent {
			t.Fatal("readback changed scope or leaked its response")
		}
	} else {
		if len(raw) == 0 || !bytes.Equal(raw, result.HostVolume) || result.provider.phase != "host-volume-verified" || s.verification.Schema != "HostVolumeVerifiedV1" {
			t.Fatal("missing verified volume")
		}
		for _, kind := range []string{"intent", "sign-intent", "sign-result", "dispatch", "receipt", "outcome", "readback", "verified"} {
			if len(s.access.journal.records[kind].data) == 0 {
				t.Fatal("missing volume record", kind)
			}
		}
		if second := <-requests; second != sent {
			t.Fatal("readback did not bind same volume request")
		}
		if bytes.Contains(s.access.journal.records["readback"].data, []byte("Failure")) {
			t.Fatal("success gained a failure field")
		}
	}
	before, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(before, state) != nil || !slices.Contains(state.Events, "volume-certificate") {
		t.Fatal("new volume certificate not observed")
	}
	if _, err := result.prepareVolume(context.Background()); err == nil {
		t.Fatal("volume formatting replay")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("formatting replay changed provider state")
	}
	if strings.HasPrefix(state.Fault, "network-instance-access-install-volume-enroll") || strings.HasPrefix(state.Fault, "network-instance-access-install-volume-runtime") || strings.HasPrefix(state.Fault, "network-instance-access-install-volume-escrow") || strings.HasPrefix(state.Fault, "network-instance-access-install-volume-backup") {
		verifyConnectedHostRuntime(t, result, state, path, config)
	}
}

func serveHostVolume(raw net.Conn, config *ssh.ServerConfig, pass int, uncertain bool, observed chan<- hosttransport.VolumeRequest, receipt *hosttransport.VolumeReceipt, failedReadback ...bool) error {
	defer func() { _ = raw.Close() }()
	_ = raw.SetDeadline(time.Now().Add(time.Minute))
	conn, channels, requests, err := ssh.NewServerConn(raw, config)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	go ssh.DiscardRequests(requests)
	incoming, ok := <-channels
	if !ok || incoming.ChannelType() != "session" {
		return errors.New("missing volume SSH session")
	}
	channel, reqs, err := incoming.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = channel.Close() }()
	exec, ok := <-reqs
	var command struct{ Command string }
	if !ok || exec.Type != "exec" || ssh.Unmarshal(exec.Payload, &command) != nil {
		return errors.New("missing volume command")
	}
	command.Command, err = fixtureControlRead(command.Command, conn.Permissions)
	if err != nil {
		return err
	}

	_ = exec.Reply(true, nil)
	data, err := bufio.NewReader(io.LimitReader(channel, 8193)).ReadBytes('\n')
	var request hosttransport.VolumeRequest
	if err != nil || json.Unmarshal(data, &request) != nil {
		return errors.New("invalid volume input")
	}
	canonical, _ := json.Marshal(request)
	if !bytes.Equal(data, append(bytes.Clone(canonical), '\n')) {
		return errors.New("noncanonical volume input")
	}
	observed <- request
	if pass == 0 {
		if !strings.HasSuffix(command.Command, " prepare -") {
			return errors.New("unexpected volume mutation command")
		}
		if uncertain {
			return nil // Lost response after dispatch: never claim no mutation.
		}
		unit := "[Unit]\nDescription=CtrlDB approved data volume\n\n[Mount]\nWhat=/dev/disk/by-uuid/" + request.FilesystemUUID + "\nWhere=" + request.MountPoint + "\nType=xfs\nOptions=defaults,nodev,nosuid\n\n[Install]\nWantedBy=multi-user.target\n"
		*receipt = hosttransport.VolumeReceipt{Schema: "HostVolumePreparedV1", RequestSHA256: backupHash(canonical), UnitSHA256: backupHash([]byte(unit)), FilesystemUUID: request.FilesystemUUID, Device: "8:16", MountID: "321"}
	} else {
		prior, _ := json.Marshal(receipt)
		if !strings.HasSuffix(command.Command, " verify "+backupHash(prior)) {
			return errors.New("volume verification omitted original result")
		}
		receipt.Schema = "HostVolumeVerifiedV1"
	}
	response, _ := json.Marshal(receipt)
	if pass == 1 && len(failedReadback) == 1 && failedReadback[0] {
		response = []byte("SYNTHETIC_REMOTE_SECRET")
	}
	_, err = channel.Write(append(response, '\n'))
	if err != nil {
		return err
	}
	_, err = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
	return err
}
