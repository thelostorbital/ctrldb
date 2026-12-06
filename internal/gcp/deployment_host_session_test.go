// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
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

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"golang.org/x/crypto/ssh"
)

func TestHostSessionRequiresOriginalEnrollment(t *testing.T) {
	for _, r := range []*approvedDeploymentPrerequisites{nil, {}, {HostEnrollment: []byte("{}"), provider: &approvedPrivateNetwork{phase: "escrow-verified"}}} {
		if _, err := r.runHostSession(context.Background()); err == nil {
			t.Fatal("host session without enrollment custody")
		}
	}
}

func writeTestControllerFrame(w io.Writer, frame hostoperation.ControllerFrame) error {
	raw, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	framed := make([]byte, 4+len(raw))
	binary.BigEndian.PutUint32(framed, uint32(len(raw)))
	copy(framed[4:], raw)
	_, err = w.Write(framed)
	return err
}

func readTestControllerFrame(r io.Reader) (hostoperation.ControllerFrame, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return hostoperation.ControllerFrame{}, err
	}
	raw := make([]byte, binary.BigEndian.Uint32(size[:]))
	if _, err := io.ReadFull(r, raw); err != nil {
		return hostoperation.ControllerFrame{}, err
	}
	var frame hostoperation.ControllerFrame
	return frame, json.Unmarshal(raw, &frame)
}

// serveHostSession plays the enrolled runner: it prepares real host material,
// verifies the signed admission with the enrolled key, acknowledges the claim
// and a fixed number of ownership refreshes, then disconnects.
func serveHostSession(raw net.Conn, config *ssh.ServerConfig, runner []byte, public ed25519.PublicKey, acks int) error {
	return serveHostSessionWithInitialization(raw, config, runner, public, acks, false)
}

func serveHostSessionWithInitialization(raw net.Conn, config *ssh.ServerConfig, runner []byte, public ed25519.PublicKey, acks int, initialized bool) error {
	return servePreparedHostSession(raw, config, runner, public, func(channel io.ReadWriter, _ hostoperation.ValidatedRunnerInput, request hostoperation.Request, claim string) error {
		for i := 0; i < acks; i++ {
			frame, err := readTestControllerFrame(channel)
			if err != nil || frame.Kind != "ownership" || len(frame.Signature) != ed25519.SignatureSize || !ed25519.Verify(public, frame.Document, frame.Signature) {
				return errors.New("ownership refresh")
			}
			var proof hostoperation.ControllerOwnershipProof
			if json.Unmarshal(frame.Document, &proof) != nil || proof.ClaimSHA256 != claim || proof.Sequence != uint64(i+1) {
				return errors.New("ownership proof")
			}
			sum := sha256.Sum256(frame.Document)
			recorded, _ := json.Marshal(hostoperation.ControllerOwnershipAcknowledgement{Schema: "HostControllerOwnershipRecordedV1", ClaimSHA256: claim, Sequence: proof.Sequence, ProofSHA256: hex.EncodeToString(sum[:])})
			if err := writeTestControllerFrame(channel, hostoperation.ControllerFrame{Kind: "ownership-recorded", Document: recorded}); err != nil {
				return err
			}
			if initialized && i == 0 {
				if err := writeTestHostInitialization(channel, request, claim); err != nil {
					return err
				}
			}
		}
		// Like the host, keep the stream open: stop acknowledging and wait for the
		// controller's next proof (or close), so the session ends on a missing
		// acknowledgement rather than on a transport teardown.
		_, _ = readTestControllerFrame(channel)
		return nil
	})
}

// hostSessionFixtureLimit bounds one fixture host session's connection. A
// real host session lives until its request expires (at most 30 minutes); a
// live-timings test raises the limit to that.
var hostSessionFixtureLimit = 4 * time.Minute

func servePreparedHostSession(raw net.Conn, config *ssh.ServerConfig, runner []byte, public ed25519.PublicKey, exchange func(io.ReadWriter, hostoperation.ValidatedRunnerInput, hostoperation.Request, string) error) error {
	defer func() { _ = raw.Close() }()
	_ = raw.SetDeadline(time.Now().Add(hostSessionFixtureLimit))
	conn, channels, requests, err := ssh.NewServerConn(raw, config)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	go ssh.DiscardRequests(requests)
	incoming, ok := <-channels
	if !ok || incoming.ChannelType() != "session" {
		return errors.New("missing runner session")
	}
	channel, reqs, err := incoming.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = channel.Close() }()
	exec, ok := <-reqs
	var command struct{ Command string }
	if !ok || exec.Type != "exec" || ssh.Unmarshal(exec.Payload, &command) != nil {
		return errors.New("missing runner command")
	}
	command.Command, err = fixtureControlRead(command.Command, conn.Permissions)
	if err != nil {
		return err
	}

	_ = exec.Reply(true, nil)
	input, err := hostoperation.ParseRunnerInput(runner, time.Now().UTC())
	if err != nil {
		return err
	}
	expected := "/usr/bin/sudo -n -- " + input.StackDirectory() + "/.release-" + input.BundleSHA256() + "/ctrldb-agent run-session --stack " + input.StackDirectory() + " --session-key-sha256 " + backupHash(public)
	if command.Command != expected {
		return errors.New("runner command " + command.Command)
	}
	prepared, err := input.Prepare(context.Background(), time.Now().UTC().Truncate(time.Second))
	if err != nil {
		return err
	}
	defer func() { _ = prepared.Close() }()
	request, err := prepared.Request()
	if err != nil {
		return err
	}
	ca, err := prepared.CertificatePEM()
	if err != nil {
		return err
	}
	document, _ := json.Marshal(hostoperation.PreparedPublicInitialization{Schema: "HostPreparedInitializationV1", Request: request, CertificatePEM: ca})
	if err := writeTestControllerFrame(channel, hostoperation.ControllerFrame{Kind: "prepared", Document: document}); err != nil {
		return err
	}
	admission, err := readTestControllerFrame(channel)
	if err != nil || admission.Kind != "admission" {
		return errors.New("missing admission")
	}
	if _, err := hostoperation.VerifyAdmission(public, admission.Document, admission.Signature, time.Now().UTC()); err != nil {
		return err
	}
	sum := sha256.Sum256(admission.Document)
	claim := hex.EncodeToString(sum[:])
	ack, _ := json.Marshal(hostoperation.ControllerClaimAcknowledgement{Schema: "HostControllerClaimV1", ClaimSHA256: claim})
	if err := writeTestControllerFrame(channel, hostoperation.ControllerFrame{Kind: "claimed", Document: ack}); err != nil {
		return err
	}
	return exchange(channel, input, request, claim)
}

func writeTestHostInitialization(channel io.Writer, request hostoperation.Request, claim string) error {
	at := time.Now().UTC()
	first := hostmongo.Snapshot{ReplicaSet: request.ReplicaSet, Node: request.MemberDNS + ":27017", RegistryID: strings.Repeat("1", 24), PBMVersion: "2.15.0", MongoVersion: "8.0.32", Heartbeat: hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: 1}, ClusterTime: hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: 1}, ObservedAt: at}
	second := first
	// Adjacent wall-clock reads can be identical on macOS. Observe again
	// after a real interval so this fixture reports two distinct instants.
	time.Sleep(time.Millisecond)
	second.ObservedAt = time.Now().UTC()
	second.Heartbeat.Increment++
	second.ClusterTime = second.Heartbeat
	event := struct {
		Schema                   string                            `json:"schema"`
		Heartbeat                hostoperation.PBMHeartbeatReceipt `json:"heartbeat"`
		BackupProtectionVerified bool                              `json:"backupProtectionVerified"`
		ClaimReleased            bool                              `json:"claimReleased"`
	}{Schema: "HostControllerInitializationV1", Heartbeat: hostoperation.PBMHeartbeatReceipt{Schema: "HostPBMHeartbeatV1", ClaimSHA256: claim, ContainerID: strings.Repeat("a", 64), First: first, Second: second, VerifiedAt: time.Now().UTC()}}
	document, err := json.Marshal(event)
	if err != nil {
		return err
	}
	if err := writeTestControllerFrame(channel, hostoperation.ControllerFrame{Kind: "initialized", Document: document}); err != nil {
		return err
	}
	return nil
}

// verifyConnectedHostSession continues the original enrolled host. The peer
// stops acknowledging after two refreshes, so the session must end without completion,
// preserve every record, poison the provider and refuse a second session.
func verifyConnectedHostSession(t *testing.T, result *approvedDeploymentPrerequisites, state *storageFactorySDKState, path string, server *ssh.ServerConfig) {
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
		t.Fatal("IAP fixture")
	}
	e := result.provider.hostEnrollment
	served := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			served <- err
			return
		}
		served <- serveHostSession(conn, server, e.runner, ed25519.PublicKey(e.public), 2)
	}()
	progress, sessionErr := result.runHostSession(context.Background())
	_ = listener.Close()
	select {
	case err := <-served:
		if err != nil {
			t.Fatal("host peer", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("host peer did not finish")
	}
	if sessionErr == nil || !strings.Contains(sessionErr.Error(), "investigate") {
		t.Fatal("session without terminal closure reported success", sessionErr)
	}
	if !progress.AdmissionDispatched || !progress.ClaimRecorded || progress.Initialized || progress.ProtectionCompleted != 0 {
		t.Fatal("session progress", progress)
	}
	s := result.provider.hostSession
	if s == nil || !result.provider.failed || s.request == nil {
		t.Fatal("session did not bind its admitted request or poison the provider")
	}
	for _, kind := range []string{"intent", "sign-intent", "sign-result", "host-session-1", "host-session-2", "outcome"} {
		if len(s.access.journal.records[kind].data) == 0 {
			t.Fatal("session record missing", kind)
		}
	}
	operation := result.provider.owner.storage.gate.approval.Scope().OperationID
	directory := result.provider.owner.storage.gate.journal.directory.Path()
	for _, name := range []string{"host-admission-" + operation + ".intent.json", "host-admission-" + operation + ".result.json", "host-admission-" + operation + ".ownership.00000000000000000001.intent.json", "host-admission-" + operation + ".ownership.00000000000000000002.result.json"} {
		if _, err := os.Stat(filepath.Join(directory, name)); err != nil {
			t.Fatal("admission record missing", name)
		}
	}
	before, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(before, state) != nil || !slices.Contains(state.Events, "session-certificate") {
		t.Fatal("fresh session certificate missing")
	}
	if _, err := result.runHostSession(context.Background()); err == nil {
		t.Fatal("host session replay")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("host session replay changed provider state")
	}
}
