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

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"golang.org/x/crypto/ssh"
)

// Synthetic bytes exercise bounded streaming/orchestration only. Native catalog
// hashing is tested separately; this server never executes a native agent.
type runtimeFixturePayload struct{}

func (runtimeFixturePayload) SHA256() string                       { return hostruntime.CatalogSHA256() }
func (runtimeFixturePayload) Size() int64                          { return hostruntime.TransferSize() }
func (runtimeFixturePayload) Revalidate(ctx context.Context) error { return ctx.Err() }
func (runtimeFixturePayload) WriteTo(ctx context.Context, w io.Writer) error {
	remaining := hostruntime.TransferSize()
	data := make([]byte, 32<<10)
	for remaining > 0 {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		size := int64(len(data))
		if remaining < size {
			size = remaining
		}
		n, err := w.Write(data[:size])
		if err != nil {
			return err
		}
		if int64(n) != size {
			return io.ErrShortWrite
		}
		remaining -= size
	}
	return nil
}
func TestApprovedHostRuntimeUncertainThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-runtime-uncertain"})
}
func TestHostRuntimeRequiresOriginalCustody(t *testing.T) {
	for _, r := range []*approvedDeploymentPrerequisites{nil, {}, {provider: &approvedPrivateNetwork{phase: "host-installed"}}} {
		if raw, err := r.stageRuntime(context.Background(), runtimeFixturePayload{}); err == nil || len(raw) != 0 {
			t.Fatal("runtime without original custody")
		}
	}
}
func verifyConnectedHostRuntime(t *testing.T, result *approvedDeploymentPrerequisites, state *storageFactorySDKState, path string, server *ssh.ServerConfig) {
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
	if os.WriteFile(filepath.Join(state.SDK, "host-install-iap.json"), fixture, 0600) != nil {
		t.Fatal("runtime IAP fixture")
	}
	uncertain := state.Fault == "network-instance-access-install-volume-runtime-uncertain"
	done := make(chan error, 1)
	observed := make(chan hostoperation.RuntimeTransferRequest, 2)
	go func() {
		var receipt hostoperation.RuntimeTransferReceipt
		for pass := 0; pass < 2; pass++ {
			conn, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			err = serveHostRuntime(conn, server, pass, uncertain, &receipt, observed)
			if err != nil || uncertain {
				done <- err
				return
			}
		}
		done <- nil
	}()
	raw, stageErr := result.stageRuntime(context.Background(), runtimeFixturePayload{})
	_ = listener.Close()
	select {
	case serverErr := <-done:
		if serverErr != nil && stageErr == nil {
			t.Fatal(serverErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runtime server did not stop")
	}
	s := result.provider.hostRuntime
	if s == nil || s.access.journal == nil {
		t.Fatal("runtime attempt missing", stageErr)
	}
	if stageErr != nil && !uncertain {
		var stages []string
		for kind := range s.access.journal.records {
			stages = append(stages, kind)
		}
		slices.Sort(stages)
		t.Fatal("runtime staging", stageErr, "stages", stages)
	}
	if (stageErr != nil) != uncertain || !s.outcome.DispatchAttempted {
		t.Fatal("runtime dispatch/outcome", stageErr)
	}
	var sent hostoperation.RuntimeTransferRequest
	select {
	case sent = <-observed:
	default:
		t.Fatal("runtime transfer not reached")
	}
	if sent != s.request || sent.InstanceID != result.provider.instanceObservation.identity.ID || sent.DataDevice != inputs.DataDevice || sent.BootDevice != inputs.Instance+"-boot" || sent.CatalogSHA256 != hostruntime.CatalogSHA256() {
		t.Fatal("runtime identity binding")
	}
	if uncertain {
		if len(result.HostRuntime) != 0 || s.outcome.Receipt != nil || len(s.access.journal.records["verified"].data) != 0 {
			t.Fatal("uncertain runtime claimed completion")
		}
	} else {
		if len(raw) == 0 || !bytes.Equal(raw, result.HostRuntime) || result.provider.phase != "host-runtime-staged" || s.verification.Schema != "HostRuntimeVerifiedV1" {
			t.Fatal("missing runtime readback")
		}
		if second := <-observed; second != sent {
			t.Fatal("runtime readback changed scope")
		}
		for _, kind := range []string{"intent", "sign-intent", "sign-result", "dispatch", "receipt", "outcome", "readback", "verified"} {
			if len(s.access.journal.records[kind].data) == 0 {
				t.Fatal("runtime record missing", kind)
			}
		}
	}
	before, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(before, state) != nil || !slices.Contains(state.Events, "runtime-certificate") {
		t.Fatal("fresh runtime certificate missing")
	}
	if _, err := result.stageRuntime(context.Background(), runtimeFixturePayload{}); err == nil {
		t.Fatal("runtime replay")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("runtime replay changed provider")
	}
	if !uncertain && strings.HasPrefix(state.Fault, "network-instance-access-install-volume-escrow") {
		verifyConnectedEscrow(t, result, state, path)
	}
	if !uncertain && strings.HasPrefix(state.Fault, "network-instance-access-install-volume-backup") && verifyConnectedEscrow(t, result, state, path) {
		verifyConnectedBackupStorage(t, result, state, path)
	}
	if !uncertain && strings.HasPrefix(state.Fault, "network-instance-access-install-volume-enroll") && verifyConnectedEscrow(t, result, state, path) && verifyConnectedBackupStorage(t, result, state, path) && verifyConnectedHostMetrics(t, result, state, path) {
		verifyConnectedHostEnrollment(t, result, state, path, server)
	}
}
func serveHostRuntime(raw net.Conn, config *ssh.ServerConfig, pass int, uncertain bool, receipt *hostoperation.RuntimeTransferReceipt, observed chan<- hostoperation.RuntimeTransferRequest) error {
	defer func() { _ = raw.Close() }()
	_ = raw.SetDeadline(time.Now().Add(2 * time.Minute))
	conn, channels, requests, err := ssh.NewServerConn(raw, config)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	go ssh.DiscardRequests(requests)
	incoming, ok := <-channels
	if !ok || incoming.ChannelType() != "session" {
		return errors.New("runtime session")
	}
	channel, reqs, err := incoming.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = channel.Close() }()
	exec, ok := <-reqs
	var command struct{ Command string }
	if !ok || exec.Type != "exec" || ssh.Unmarshal(exec.Payload, &command) != nil {
		return errors.New("runtime command")
	}
	command.Command, err = fixtureControlRead(command.Command, conn.Permissions)
	if err != nil {
		return err
	}

	_ = exec.Reply(true, nil)
	reader := bufio.NewReaderSize(channel, 8192)
	line, err := reader.ReadSlice('\n')
	var request hostoperation.RuntimeTransferRequest
	if err != nil || json.Unmarshal(line, &request) != nil || !request.ValidAt(time.Now().UTC()) {
		return errors.New("runtime request")
	}
	observed <- request
	prefix := "/usr/bin/sudo -n -- " + request.Stack + "/.release-" + request.BundleSHA256 + "/ctrldb-agent "
	if pass == 0 {
		expected := prefix + "stage-runtime --stack " + request.Stack + " --request-sha256 " + request.SHA256()
		if command.Command != expected {
			return errors.New("runtime transfer command")
		}
		n, err := io.Copy(io.Discard, io.LimitReader(reader, hostruntime.TransferSize()+1))
		if err != nil || n != hostruntime.TransferSize() {
			return errors.New("runtime stream length")
		}
		if uncertain {
			return nil
		}
		source, _ := hostruntime.SourceDirectory(request.Stack)
		*receipt = hostoperation.RuntimeTransferReceipt{Schema: "HostRuntimeStagedV1", RequestSHA256: request.SHA256(), CatalogSHA256: request.CatalogSHA256, SourceDirectory: source, RecordedAt: time.Now().UTC()}
	} else {
		result, _ := json.Marshal(receipt)
		// Readback uses its own fresh credential; the host receives that
		// credential's short expiry as the read-only verification deadline.
		expected := prefix + "verify-runtime --stack " + request.Stack + " --request-sha256 " + request.SHA256() + " --receipt-sha256 " + backupHash(result) + " --readback-expires-at "
		deadline, err := time.Parse(time.RFC3339, strings.TrimPrefix(command.Command, expected))
		now := time.Now().UTC()
		if !strings.HasPrefix(command.Command, expected) || err != nil || deadline.Location() != time.UTC || !now.Before(deadline) || deadline.Sub(now) > 5*time.Minute {
			return errors.New("runtime verification command")
		}
		got, err := io.ReadAll(io.LimitReader(reader, 8193))
		if err != nil || !bytes.Equal(got, append(result, '\n')) {
			return errors.New("runtime original receipt")
		}
		receipt.Schema = "HostRuntimeVerifiedV1"
	}
	response, _ := json.Marshal(receipt)
	if _, err := channel.Write(append(response, '\n')); err != nil {
		return err
	}
	_, err = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
	return err
}
