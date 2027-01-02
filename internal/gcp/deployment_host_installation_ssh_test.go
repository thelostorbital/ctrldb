// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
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
	if slices.Contains(s.Events, event) && !slices.Contains(s.Events, "host-readback-certificate") {
		event = "host-readback-certificate"
	} else if slices.Contains(s.Events, event) {
		if !strings.HasPrefix(s.Fault, "network-instance-access-install-volume") {
			t.Fatal("duplicate certificate")
		}
		event = "volume-certificate"
		if slices.Contains(s.Events, event) {
			if !strings.HasPrefix(s.Fault, "network-instance-access-install-volume-enroll") && !strings.HasPrefix(s.Fault, "network-instance-access-install-volume-runtime") && !strings.HasPrefix(s.Fault, "network-instance-access-install-volume-escrow") && !strings.HasPrefix(s.Fault, "network-instance-access-install-volume-backup") {
				t.Fatal("duplicate volume certificate")
			}
			event = "runtime-certificate"
			// The runtime stage takes a second, read-only certificate for its
			// readback, as installation does.
			if slices.Contains(s.Events, event) && !slices.Contains(s.Events, "runtime-readback-certificate") {
				event = "runtime-readback-certificate"
			} else if slices.Contains(s.Events, event) {
				if !strings.HasPrefix(s.Fault, "network-instance-access-install-volume-enroll") {
					t.Fatal("duplicate runtime certificate")
				}
				event = "enrollment-certificate"
				// Enrollment also takes a read-only certificate for its readback.
				if slices.Contains(s.Events, event) && !slices.Contains(s.Events, "enrollment-readback-certificate") {
					event = "enrollment-readback-certificate"
				} else if slices.Contains(s.Events, event) {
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

// serveHostProbe answers the connection check that precedes an installation.
// As in a new project, the relay accepts two tunnels and drops them before one
// reaches the host. A probe must send nothing.
func serveHostProbe(listener net.Listener) error {
	for attempt := range 3 {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		if attempt < 2 {
			_ = conn.Close()
			continue
		}
		_, err = conn.Write([]byte("SSH-2.0-fixture\r\n"))
		sent, _ := io.ReadAll(conn) // Ends when the probe closes its tunnel.
		_ = conn.Close()
		if err != nil || len(sent) != 0 {
			return errors.New("host probe sent data or failed")
		}
	}
	return nil
}

func init() { hostConnectionInterval = 10 * time.Millisecond }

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
	expectedControl, err := result.provider.stageControlRead(&deploymentHostInstaller{inputs: inputs, pin: BootstrapHostKeyTarget{InstanceID: original.ID}})
	if err != nil {
		t.Fatal(err)
	}
	expectedControlJSON, _ := json.Marshal(expectedControl)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	server := &ssh.ServerConfig{PublicKeyCallback: func(metadata ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if state.Fault == "network-instance-access-install-ssh-rejected" {
			return nil, errors.New("sensitive fixture provider rejection")
		}
		cert, ok := key.(*ssh.Certificate)
		if !ok || metadata.User() != "operator_example_invalid" || !bytes.Equal(cert.SignatureKey.Marshal(), ca.PublicKey().Marshal()) {
			return nil, errors.New("fixture rejected login")
		}
		checker := ssh.CertChecker{}
		return &ssh.Permissions{Extensions: map[string]string{"control-read": string(expectedControlJSON), "fault": state.Fault}}, checker.CheckCert(metadata.User(), cert)
	}}
	server.AddHostKey(host)
	fixture, _ := json.Marshal(hostInstallIAPFixture{listener.Addr().String(), inputs.Instance})
	if err := os.WriteFile(filepath.Join(state.SDK, "host-install-iap.json"), fixture, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		var receipt hosttransport.BootstrapReceipt
		for state.Fault == "network-instance-access-install-unreachable" {
			conn, err := listener.Accept()
			if err != nil {
				done <- nil
				return
			}
			_ = conn.Close()
		}
		if err := serveHostProbe(listener); err != nil {
			done <- err
			return
		}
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
	if state.Fault == "network-instance-access-install-unreachable" {
		if installErr == nil || !strings.Contains(installErr.Error(), "no tunnel reached the new VM's SSH server; the last gcloud tunnel ") || !strings.Contains(installErr.Error(), " code=") || !strings.Contains(installErr.Error(), "CLOUDSDK_CONFIG") {
			t.Fatal("the operator is not told why", installErr)
		}
		installer := result.provider.hostInstaller
		for _, record := range []string{"sign-intent", "dispatch", "receipt", "outcome", "verified"} {
			if len(installer.journal.records[record].data) != 0 {
				t.Fatal("went on without a connection", record)
			}
		}
		if installer.outcome.DispatchAttempted || <-done != nil {
			t.Fatal("installation dispatched without a connection")
		}
		if _, again := result.installHost(context.Background(), f.Executable, f.Archive, f.Key); again == nil {
			t.Fatal("failed installer replay admitted")
		}
		return
	}
	if state.Fault == "network-instance-access-install-ssh-rejected" {
		if installErr == nil || len(result.HostInstallation) != 0 {
			t.Fatal("rejected SSH claimed installation")
		}
		installer := result.provider.hostInstaller
		var failure hosttransport.SessionFailureEvidence
		data := installer.journal.records["transport-failure"].data
		if json.Unmarshal(data, &failure) != nil || failure.Stage != "ssh-handshake" || failure.TimedOut || failure.Canceled || bytes.Contains(data, []byte("sensitive")) {
			t.Fatal("safe setup diagnostic not preserved", failure)
		}
		if !installer.outcome.DispatchAttempted || installer.outcome.Receipt != nil || len(installer.journal.records["verified"].data) != 0 {
			t.Fatal("rejected setup produced completion evidence")
		}
		if _, again := result.installHost(context.Background(), f.Executable, f.Archive, f.Key); again == nil {
			t.Fatal("failed installer replay admitted")
		}
		return
	}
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
	if state.Fault == "network-instance-access-install-readback-certificate-uncertain" {
		if installErr == nil || len(result.HostInstallation) != 0 {
			t.Fatal("uncertain readback certificate claimed verified installation")
		}
		records := result.provider.hostInstaller.journal.records
		var signed struct{ Succeeded bool }
		if len(records["receipt"].data) == 0 || len(records["outcome"].data) == 0 || len(records["readback-sign-intent"].data) == 0 || json.Unmarshal(records["readback-sign-result"].data, &signed) != nil || signed.Succeeded || len(records["readback"].data) != 0 || len(records["verified"].data) != 0 {
			t.Fatal("uncertain readback signing lost installation receipt or claimed verification")
		}
		select {
		case serverErr := <-done:
			if serverErr == nil {
				t.Fatal("verification connected after uncertain signing")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("SSH fixture did not stop")
		}
		before, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(before, state) != nil || !slices.Contains(state.Events, "host-readback-certificate") {
			t.Fatal("readback certificate issuance not reached")
		}
		if _, err := result.installHost(context.Background(), f.Executable, f.Archive, f.Key); err == nil {
			t.Fatal("uncertain readback signing replayed installation")
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("retry changed provider state")
		}
		return
	}
	if state.Fault == "network-instance-access-install-control-read-denied" {
		if installErr == nil || len(result.HostInstallation) != 0 {
			t.Fatal("denied control read claimed installation")
		}
		select {
		case err := <-done:
			if !errors.Is(err, errFixtureControlRead) {
				t.Fatal("wrong preflight refusal", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("preflight fixture did not stop")
		}
		records := result.provider.hostInstaller.journal.records
		if len(records["sign-intent"].data) == 0 || len(records["verified"].data) != 0 || len(records["readback"].data) != 0 {
			t.Fatal("denied read crossed installation boundary")
		}
		if _, err := result.installHost(context.Background(), f.Executable, f.Archive, f.Key); err == nil {
			t.Fatal("denied installation replayed")
		}
		return
	}
	if state.Fault == "network-instance-access-install-readback-invalid" {
		if installErr == nil || len(result.HostInstallation) != 0 {
			t.Fatal("invalid readback claimed installation")
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("readback fixture did not finish")
		}
		records := result.provider.hostInstaller.journal.records
		var readback struct {
			Succeeded bool
			Failure   *hosttransport.SessionFailureEvidence
		}
		data := records["readback"].data
		if json.Unmarshal(data, &readback) != nil || readback.Succeeded || readback.Failure == nil || readback.Failure.Stage != "verification-json" || bytes.Contains(data, []byte("SYNTHETIC_REMOTE_SECRET")) {
			t.Fatal("safe readback diagnostic not preserved", readback)
		}
		if len(records["receipt"].data) == 0 || len(records["verified"].data) != 0 {
			t.Fatal("failed readback lost receipt or claimed completion")
		}
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := result.installHost(context.Background(), f.Executable, f.Archive, f.Key); err == nil {
			t.Fatal("failed readback replayed installation")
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
	for _, kind := range []string{"intent", "sign-intent", "sign-result", "dispatch", "receipt", "outcome", "readback-sign-intent", "readback-sign-result", "readback", "verified"} {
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
	if len(slices.DeleteFunc(slices.Clone(state.Events), func(s string) bool { return s != "host-readback-certificate" })) != 1 {
		t.Fatal("read-only certificate dispatch count")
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
	command.Command, err = fixtureControlRead(command.Command, conn.Permissions)
	if err != nil {
		return err
	}

	_ = request.Reply(true, nil)
	payload, err := io.ReadAll(io.LimitReader(channel, 2<<20))
	if err != nil {
		return err
	}
	args := strings.Fields(command.Command)
	var response any
	if pass == 0 {
		// The fixed loader reads exactly the executable; the archive follows.
		loader := slices.Index(args, "ctrldb-bootstrap-loader")
		if loader < 0 || loader+2 >= len(args) || args[loader+1] != strconv.Itoa(len(f.Executable)) || !bytes.Equal(payload, append(bytes.Clone(f.Executable), f.Archive...)) {
			return errors.New("wrong transferred payload")
		}
		expiry, err := time.Parse(time.RFC3339, fixtureFlag(args, "--expires-at"))
		if err != nil || args[loader+2] != f.Review.BootstrapSHA256 || fixtureFlag(args, "--approved-digest") != f.Review.BundleSHA256 {
			return errors.New("wrong installer arguments")
		}
		*receipt = hosttransport.BootstrapReceipt{Schema: "BootstrapResultV1", State: "installed", Operation: fixtureFlag(args, "--operation-id"), Stack: fixtureFlag(args, "--stack-name"), Digest: fixtureFlag(args, "--approved-digest"), Created: true, ActivationPossible: true, Activated: true, RecordedAt: time.Now().UTC(), ExpiresAt: expiry}
		response = *receipt
	} else {
		if len(args) < 6 || len(payload) != 0 || !strings.Contains(command.Command, "/ctrldb-agent verify-installation --stack ") {
			return errors.New("unexpected verification input")
		}
		values := []string{fixtureFlag(args, "--bundle-sha256"), fixtureFlag(args, "--key-sha256"), fixtureFlag(args, "--signature-sha256"), fixtureFlag(args, "--result-sha256"), fixtureFlag(args, "--operation-id"), filepath.Base(fixtureFlag(args, "--stack"))}
		saved, _ := json.Marshal(receipt)
		want := []string{f.Review.BundleSHA256, f.Review.ReleaseKeySHA256, f.Review.SignatureSHA256, backupHash(saved), receipt.Operation, receipt.Stack}
		if !slices.Equal(values, want) {
			return errors.New("readback did not bind original installation receipt")
		}
		response = hosttransport.BootstrapVerification{Schema: "HostInstallationVerificationV1", ManifestSHA256: values[0], PublicKeySHA256: values[1], SignatureSHA256: values[2], ResultSHA256: values[3], Files: f.Review.Files, SnapshotSHA256: strings.Repeat("e", 64)}
	}
	encoded, _ := json.Marshal(response)
	if pass == 1 && conn.Permissions != nil && conn.Permissions.Extensions["fault"] == "network-instance-access-install-readback-invalid" {
		encoded = []byte("SYNTHETIC_REMOTE_SECRET")
	}
	if _, err = channel.Write(append(encoded, '\n')); err != nil {
		return err
	}
	_, err = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
	return err
}

var errFixtureControlRead = errors.New("fixture denied exact control-object read")

// The provider fixture verifies the exact production preflight and its custody
// target before it simulates any host command. The host-side Go check is
// tested in hostoperation; this fixture never claims a real GCS read. After
// installation the installed agent runs the check as a command prefix; before
// installation the pinned ctrldb-bootstrap receives it as its final flag.
func fixtureControlRead(command string, permissions *ssh.Permissions) (string, error) {
	// A restore rehearsal's target reads no control object: its commands
	// carry no preflight.
	if permissions != nil && permissions.Extensions["control-read"] == "none" {
		if strings.Contains(command, " --control-read ") || strings.Contains(command, " control-read --target ") {
			return "", errors.New("unexpected control preflight on a restore target")
		}
		return command, nil
	}
	var encoded, suffix string
	var ok bool
	if strings.HasPrefix(command, "/usr/bin/sudo -n -- /bin/sh -c '") {
		cut := strings.LastIndex(command, " --control-read ")
		if cut < 0 || strings.Contains(command[cut+len(" --control-read "):], " ") {
			return "", errors.New("missing exact control preflight")
		}
		encoded, suffix, ok = command[cut+len(" --control-read "):], command[:cut], true
	} else {
		agent, rest, found := strings.Cut(command, " control-read --target ")
		if !found || !strings.HasPrefix(agent, "/usr/bin/sudo -n -- /opt/") || !strings.HasSuffix(agent, "/ctrldb-agent") || strings.Contains(agent, " && ") {
			return "", errors.New("missing exact control preflight")
		}
		encoded, suffix, ok = strings.Cut(rest, " && ")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	var target hosttransport.ControlReadTarget
	if !ok || suffix == "" || err != nil || json.Unmarshal(raw, &target) != nil || !target.Valid() {
		return "", errors.New("invalid control read target")
	}
	canonical, _ := json.Marshal(target)
	if !bytes.Equal(raw, canonical) {
		return "", errors.New("noncanonical control read target")
	}
	if permissions != nil {
		if expected := permissions.Extensions["control-read"]; expected != "" && expected != string(raw) {
			return "", errors.New("wrong original control read target")
		}
		if permissions.Extensions["fault"] == "network-instance-access-install-control-read-denied" {
			return "", errFixtureControlRead
		}
	}
	return suffix, nil
}

// fixtureFlag returns the value after the only occurrence of name.
func fixtureFlag(fields []string, name string) string {
	value := ""
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == name {
			if value != "" {
				return ""
			}
			value = fields[i+1]
		}
	}
	return value
}
