// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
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

	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"golang.org/x/crypto/ssh"
)

func hostInstallCertificateReply(t *testing.T, s *storageFactorySDKState, payload []byte) any {
	t.Helper()
	var target osloginCertificateTarget
	if s.Installation == nil || s.HostReadPolicy == nil || json.Unmarshal(payload, &target) != nil || !target.valid() || target.InstanceID != s.Instance["id"] {
		t.Fatal("invalid or duplicate certificate request")
	}
	event := "host-certificate"
	if slices.Contains(s.Events, event) {
		if !strings.HasPrefix(s.Fault, "network-instance-access-install-volume") {
			t.Fatal("duplicate certificate")
		}
		event = "volume-certificate"
		if slices.Contains(s.Events, event) {
			if !strings.HasPrefix(s.Fault, "network-instance-access-install-volume-enroll") && !strings.HasPrefix(s.Fault, "network-instance-access-install-volume-runtime") && !strings.HasPrefix(s.Fault, "network-instance-access-install-volume-escrow") && !strings.HasPrefix(s.Fault, "network-instance-access-install-volume-backup") {
				t.Fatal("duplicate volume certificate")
			}
			event = "runtime-certificate"
			if slices.Contains(s.Events, event) {
				if !strings.HasPrefix(s.Fault, "network-instance-access-install-volume-enroll") {
					t.Fatal("duplicate runtime certificate")
				}
				event = "enrollment-certificate"
				if slices.Contains(s.Events, event) {
					event = "session-certificate"
					if slices.Contains(s.Events, event) {
						t.Fatal("duplicate session certificate")
					}
				}
			}
		}
	}
	ca, err := ssh.NewSignerFromKey(ed25519.PrivateKey(s.Installation.LoginCA))
	if err != nil {
		t.Fatal(err)
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(target.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	cert := &ssh.Certificate{Key: key, CertType: ssh.UserCert, KeyId: "synthetic-oslogin", ValidPrincipals: []string{"operator_example_invalid"}, ValidAfter: uint64(now.Add(-time.Second).Unix()), ValidBefore: uint64(now.Add(4 * time.Minute).Unix())}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	s.Events = append(s.Events, event)
	return map[string]string{"signedSshPublicKey": string(ssh.MarshalAuthorizedKey(cert))}
}

type hostInstallIAPFixture struct{ Address, Instance string }

// Only the synthetic gcloud test executable uses this loopback forwarding path.
// Production still launches its ordinary scoped IAP process and pinned SSH.
func runHostInstallIAPFixture() bool {
	raw, err := os.ReadFile(filepath.Join(os.Getenv("CLOUDSDK_CONFIG"), "host-install-iap.json"))
	if os.IsNotExist(err) {
		return false
	}
	var fixture hostInstallIAPFixture
	if err != nil || json.Unmarshal(raw, &fixture) != nil {
		os.Exit(41)
	}
	want := []string{"compute", "start-iap-tunnel", fixture.Instance, "22", "--listen-on-stdin", "--account=operator@example.invalid", "--project=example-project", "--zone=us-central1-a", "--quiet", "--verbosity=error"}
	host, _, err := net.SplitHostPort(fixture.Address)
	if err != nil || host != "127.0.0.1" || !slices.Equal(os.Args[1:], want) {
		os.Exit(42)
	}
	conn, err := net.DialTimeout("tcp", fixture.Address, 5*time.Second)
	if err != nil {
		os.Exit(43)
	}
	defer func() { _ = conn.Close() }()
	go func() { _, _ = io.Copy(conn, os.Stdin); _ = conn.(*net.TCPConn).CloseWrite() }()
	_, _ = io.Copy(os.Stdout, conn)
	return true
}

func verifySuccessfulHostInstaller(t *testing.T, result *approvedDeploymentPrerequisites, state *storageFactorySDKState, path string) {
	t.Helper()
	f := state.Installation
	inputs, err := result.provider.plan.HostBootstrap(time.Now().UTC())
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
	ca, err := ssh.NewSignerFromKey(ed25519.PrivateKey(f.LoginCA))
	if err != nil {
		t.Fatal(err)
	}
	original := result.provider.instanceObservation.identity
	record, _ := json.Marshal(struct {
		Schema     string `json:"schema"`
		InstanceID string `json:"instanceId"`
		Nonce      string `json:"nonce"`
		PublicKey  string `json:"publicKey"`
	}{"BootstrapHostKeyV1", original.ID, inputs.Nonce, string(ssh.MarshalAuthorizedKey(host.PublicKey()))})
	contents := string(record) + "\n"
	if _, err := hosttransport.ParseBootstrapHostKey([]byte(contents), original.ID, inputs.Nonce); err != nil {
		t.Fatal("synthetic first-boot key", err)
	}
	serial, _ := json.Marshal(bootstrapSerialWire{contents, "0", strconv.Itoa(len(contents))})
	scriptResponse(t, state.SDK, "compute_instances_get-serial-port-output_"+original.ID, string(serial), 0)
	instance, _ := json.Marshal(bootstrapInstanceWire{original.ID, original.Name, original.CreatedAt.Format(time.RFC3339Nano), "RUNNING"})
	projection := "--format=json(id,name,creationTimestamp,status)"
	scriptResponse(t, state.SDK, "compute_instances_describe_"+original.ID+"."+backupHash([]byte(projection)), string(instance), 0)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	server := &ssh.ServerConfig{PublicKeyCallback: func(metadata ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		cert, ok := key.(*ssh.Certificate)
		if !ok || metadata.User() != "operator_example_invalid" || !bytes.Equal(cert.SignatureKey.Marshal(), ca.PublicKey().Marshal()) {
			return nil, errors.New("fixture rejected login")
		}
		checker := ssh.CertChecker{}
		return nil, checker.CheckCert(metadata.User(), cert)
	}}
	server.AddHostKey(host)
	fixture, _ := json.Marshal(hostInstallIAPFixture{listener.Addr().String(), inputs.Instance})
	if err := os.WriteFile(filepath.Join(state.SDK, "host-install-iap.json"), fixture, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		var receipt hosttransport.BootstrapReceipt
		for pass := 0; pass < 2; pass++ {
			conn, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			err = serveHostInstallation(conn, server, f, pass, &receipt)
			if err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	raw, installErr := result.installHost(context.Background(), f.Executable, f.Archive, f.Key)
	_ = listener.Close()
	if state.Fault == "network-instance-access-install-certificate-uncertain" {
		if installErr == nil || len(result.HostInstallation) != 0 {
			t.Fatal("uncertain certificate claimed installation")
		}
		installer := result.provider.hostInstaller
		if installer == nil || installer.journal == nil {
			t.Fatal("missing certificate attempt journal")
		}
		records := installer.journal.records
		var outcome struct{ Succeeded bool }
		if len(records["sign-intent"].data) == 0 || json.Unmarshal(records["sign-result"].data, &outcome) != nil || outcome.Succeeded || len(records["dispatch"].data) != 0 {
			t.Fatal("uncertain certificate crossed installation boundary")
		}
		select {
		case serverErr := <-done:
			if serverErr == nil {
				t.Fatal("SSH work after uncertain certificate")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("SSH fixture did not stop")
		}
		before, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(before, state) != nil || !slices.Contains(state.Events, "host-certificate") {
			t.Fatal("certificate issuance not reached")
		}
		if _, err := result.installHost(context.Background(), f.Executable, f.Archive, f.Key); err == nil {
			t.Fatal("uncertain certificate retried")
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("retry changed provider state")
		}
		return
	}
	if installErr != nil {
		var stages []string
		installer := result.provider.hostInstaller
		if installer != nil && installer.journal != nil {
			for kind := range installer.journal.records {
				stages = append(stages, kind)
			}
		}
		slices.Sort(stages)
		t.Fatal("host install", installErr, "durable stages", stages)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SSH fixture did not finish")
	}
	if len(raw) == 0 || !bytes.Equal(raw, result.HostInstallation) || result.provider.phase != "host-installed" {
		t.Fatal("missing verified installation")
	}
	for _, kind := range []string{"intent", "sign-intent", "sign-result", "dispatch", "receipt", "outcome", "readback", "verified"} {
		if len(result.provider.hostInstaller.journal.records[kind].data) == 0 {
			t.Fatal("missing durable installation record", kind)
		}
	}
	saved, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(saved, state) != nil {
		t.Fatal("provider state")
	}
	if len(slices.DeleteFunc(slices.Clone(state.Events), func(s string) bool { return s != "host-certificate" })) != 1 {
		t.Fatal("certificate dispatch count")
	}
	if _, err := result.installHost(context.Background(), f.Executable, f.Archive, f.Key); err == nil {
		t.Fatal("installation replay")
	}
	if strings.HasPrefix(state.Fault, "network-instance-access-install-volume") {
		verifyConnectedHostVolume(t, result, state, path, server)
	}
}

func serveHostInstallation(raw net.Conn, cfg *ssh.ServerConfig, f *deploymentHostFixture, pass int, receipt *hosttransport.BootstrapReceipt) error {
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
		return errors.New("missing session")
	}
	channel, requests, err := incoming.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = channel.Close() }()
	request, ok := <-requests
	var command struct{ Command string }
	if !ok || request.Type != "exec" || ssh.Unmarshal(request.Payload, &command) != nil {
		return errors.New("missing command")
	}
	_ = request.Reply(true, nil)
	payload, err := io.ReadAll(io.LimitReader(channel, 2<<20))
	if err != nil {
		return err
	}
	args := strings.Fields(command.Command)
	var response any
	if pass == 0 {
		if len(args) < 8 || len(payload) < 8 || binary.BigEndian.Uint64(payload[:8]) != uint64(len(f.Executable)) || !bytes.Equal(payload[8:], append(bytes.Clone(f.Executable), f.Archive...)) {
			return errors.New("wrong transferred payload")
		}
		values := args[len(args)-8:]
		expiry, err := time.Parse(time.RFC3339, values[4])
		if err != nil || values[0] != f.Review.BootstrapSHA256 || values[1] != f.Review.BundleSHA256 {
			return errors.New("wrong installer arguments")
		}
		*receipt = hosttransport.BootstrapReceipt{Schema: "BootstrapResultV1", State: "installed", Operation: values[3], Stack: values[2], Digest: values[1], Created: true, ActivationPossible: true, Activated: true, RecordedAt: time.Now().UTC(), ExpiresAt: expiry}
		response = *receipt
	} else {
		if len(args) < 6 || len(payload) != 0 {
			return errors.New("unexpected verification input")
		}
		values := args[len(args)-6:]
		saved, _ := json.Marshal(receipt)
		want := []string{f.Review.BundleSHA256, f.Review.ReleaseKeySHA256, f.Review.SignatureSHA256, backupHash(saved), receipt.Operation, receipt.Stack}
		if !slices.Equal(values, want) {
			return errors.New("readback did not bind original installation receipt")
		}
		response = hosttransport.BootstrapVerification{Schema: "HostInstallationVerificationV1", ManifestSHA256: values[0], PublicKeySHA256: values[1], SignatureSHA256: values[2], ResultSHA256: values[3], Files: f.Review.Files, SnapshotSHA256: strings.Repeat("e", 64)}
	}
	encoded, _ := json.Marshal(response)
	if _, err = channel.Write(append(encoded, '\n')); err != nil {
		return err
	}
	_, err = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
	return err
}
