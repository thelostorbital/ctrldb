// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	goflag "flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"golang.org/x/crypto/ssh"
)

func TestApprovedHostEnrollmentThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll"})
}

// TestApprovedHostEnrollmentWithLiveLatencyThroughSDK repeats the connected
// enrollment with every provider process delayed like the live provider
// (measured 0.6–3.8 s per process, 2026-10-12). It runs only when
// CTRLDB_TEST_PROVIDER_LATENCY is set, e.g. 2500ms, because it takes long.
func TestApprovedHostEnrollmentWithLiveLatencyThroughSDK(t *testing.T) {
	latency, err := time.ParseDuration(os.Getenv("CTRLDB_TEST_PROVIDER_LATENCY"))
	if err != nil || latency <= 0 {
		t.Skip("set CTRLDB_TEST_PROVIDER_LATENCY to run")
	}
	withIdentityReuse(t)
	setProviderLatency(t, latency)
	if path := os.Getenv("CTRLDB_TEST_PROCESS_TRACE"); path != "" {
		traceProviderProcesses(t, path)
	}
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll"})
}

// Exercise only policy creation at provider latency, with the real ownership
// clock and renewal actor. The fixture's host artifacts select the real clock;
// no host installation or cloud provider is involved in this test. It runs
// when selected alone (cloud-test plan policy-latency.json, part of every
// verification) or with CTRLDB_TEST_PROVIDER_LATENCY: at 1.5 s per provider
// request, a sixth for identity checks (about attempt 96's measured 1.0 s
// mean), it takes 15-25 minutes, too long to share a 30-minute package run.
// Live attempt 96 (2026-12-02) lost ownership continuity here at live latency
// while the undelayed fixture passed.
func TestApprovedPolicySeedsWithLiveLatencyThroughSDK(t *testing.T) {
	if os.Getenv("CTRLDB_TEST_PROVIDER_LATENCY") == "" && !selectedAlone(t) {
		t.Skip("run alone: cloud-test/plans/policy-latency.json")
	}
	withIdentityReuse(t)
	latency := 1500 * time.Millisecond
	if value := os.Getenv("CTRLDB_TEST_PROVIDER_LATENCY"); value != "" {
		parsed, err := time.ParseDuration(value)
		if err != nil || parsed <= 0 {
			t.Fatal("invalid CTRLDB_TEST_PROVIDER_LATENCY")
		}
		latency = parsed
	}
	t.Setenv("CTRLDB_TEST_POLICY_PROVIDER_LATENCY", latency.String())
	if path := os.Getenv("CTRLDB_TEST_PROCESS_TRACE"); path != "" {
		traceProviderProcesses(t, path)
	}
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"policy"})
}

// traceProviderProcesses writes one line per provider process: its wall time,
// mutation kind and a short label (the SDK program's first docstring line and
// target kind, or the gcloud command words), for latency profiling.
func traceProviderProcesses(t *testing.T, path string) {
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	saved := processTrace
	processTrace = func(arguments []string, mutation string) {
		var label string
		if len(arguments) > 4 && arguments[2] == "-c" {
			label = "sdk:"
			if program := strings.SplitN(arguments[3], "\"\"\"", 3); len(program) == 3 && len(program[0]) < 200 {
				label += strings.SplitN(strings.TrimSpace(program[1]), "\n", 2)[0]
			}
			var target map[string]any
			if json.Unmarshal([]byte(arguments[len(arguments)-1]), &target) == nil {
				keys := make([]string, 0, len(target))
				for k := range target {
					keys = append(keys, k)
				}
				slices.Sort(keys)
				label += fmt.Sprintf(" kind=%v mode=%v object=%v keys=%s", target["kind"], target["mode"], target["object"], strings.Join(keys, ","))
			}
		} else {
			var words []string
			for _, a := range arguments {
				if strings.HasPrefix(a, "-") {
					break
				}
				words = append(words, a)
			}
			label = "gcloud:" + strings.Join(words, " ")
		}
		mu.Lock()
		defer mu.Unlock()
		_, _ = fmt.Fprintf(file, "%s\t%s\t%s\n", time.Now().UTC().Format("15:04:05.000"), mutation, label)
	}
	t.Cleanup(func() { processTrace = saved; _ = file.Close() })
}

// TestApprovedHostEnrollmentReadbackRetryThroughSDK drops the first
// verify-enrollment connection (live attempt 145). The readback reconnects
// once, records why the first attempt failed and accepts only the complete
// second verification.
func TestApprovedHostEnrollmentReadbackRetryThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll-readback-retry"})
}

// TestApprovedHostEnrollmentGuestRetryThroughSDK drops the first guest
// identity connection (live attempt 149). The read reconnects once and
// records why the first attempt failed.
func TestApprovedHostEnrollmentGuestRetryThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll-guest-retry"})
}
func TestApprovedHostEnrollmentUncertainThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll-uncertain"})
}
func TestHostEnrollmentRequiresOriginalCustody(t *testing.T) {
	for _, r := range []*approvedDeploymentPrerequisites{nil, {}, {provider: &approvedPrivateNetwork{phase: "host-installed"}}} {
		if raw, err := enrollFixtureHost(t, r); err == nil || len(raw) != 0 {
			t.Fatal("enrollment without custody")
		}
	}
}

func verifyConnectedHostEnrollment(t *testing.T, result *approvedDeploymentPrerequisites, state *storageFactorySDKState, path string, server *ssh.ServerConfig) {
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
	var plan struct {
		Manifest json.RawMessage `json:"manifest"`
	}
	if json.Unmarshal(result.provider.plan.JSON(), &plan) != nil {
		t.Fatal("plan")
	}
	doc, err := config.DecodeManifest(plan.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	fixture, _ := json.Marshal(hostInstallIAPFixture{listener.Addr().String(), inputs.Instance})
	if os.WriteFile(filepath.Join(state.SDK, "host-install-iap.json"), fixture, 0600) != nil {
		t.Fatal("IAP fixture")
	}
	guest := hosttransport.GuestIdentity{Schema: "HostGuestIdentityV1", Project: inputs.Project, Zone: "projects/12345/zones/" + inputs.Zone, InstanceID: result.provider.instanceObservation.identity.ID, Instance: inputs.Instance, PrivateAddress: cfg.PrivateAddress(), Hostname: inputs.Instance + "." + inputs.Zone + ".c." + inputs.Project + ".internal"}
	uncertain := strings.HasSuffix(state.Fault, "-uncertain")
	dropReadback := strings.HasSuffix(state.Fault, "-readback-retry")
	dropGuest := strings.HasSuffix(state.Fault, "-guest-retry")
	done := make(chan error, 1)
	observed := make(chan hostoperation.RunnerInput, 1)
	go func() {
		var payload hostoperation.SessionEnrollmentInput
		var receipt hostoperation.SessionEnrollmentReceipt
		for pass := 0; pass < 3; pass++ {
			conn, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			if pass == 0 && dropGuest {
				// The first guest identity tunnel drops before SSH.
				dropGuest = false
				_ = conn.Close()
				pass--
				continue
			}
			if pass == 2 && dropReadback {
				// The first readback tunnel drops before SSH.
				dropReadback = false
				_ = conn.Close()
				pass--
				continue
			}
			err = serveHostEnrollment(conn, server, pass, uncertain, guest, &payload, &receipt, observed)
			if err != nil || (uncertain && pass == 1) {
				done <- err
				return
			}
		}
		done <- nil
	}()
	signer, signerPin := enrollmentSignerFixture(t)
	if raw, err := result.enrollHost(context.Background(), signer, strings.Repeat("0", 64)); err == nil || raw != nil || result.provider.hostEnrollment != nil {
		t.Fatal("mismatched signer pin reached enrollment")
	}
	raw, enrollErr := result.enrollHost(context.Background(), signer, signerPin)
	_ = listener.Close()
	select {
	case serverErr := <-done:
		if serverErr != nil && enrollErr == nil {
			t.Fatal(serverErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("enrollment server did not finish")
	}
	s := result.provider.hostEnrollment
	if s == nil || !bytes.Equal(s.public, signer.Public().(ed25519.PublicKey)) {
		t.Fatal("enrollment did not retain the selected external public key")
	}
	if s == nil || s.access.journal == nil {
		t.Fatal("missing enrollment attempt", enrollErr)
	}
	if enrollErr != nil && !uncertain {
		var stages []string
		for kind := range s.access.journal.records {
			stages = append(stages, kind)
		}
		slices.Sort(stages)
		t.Fatal("enrollment failed", enrollErr, "stages", stages)
	}
	if (enrollErr != nil) != uncertain || !s.outcome.DispatchAttempted {
		t.Fatal("enrollment dispatch/outcome", enrollErr)
	}
	var input hostoperation.RunnerInput
	select {
	case input = <-observed:
	default:
		t.Fatal("enrollment not reached")
	}
	if input.RuntimeDirectory != result.provider.hostRuntime.verification.SourceDirectory || input.Request.MemberDNS != guest.Hostname || input.Request.InstanceID != guest.InstanceID || input.Request.FilesystemUUID != result.provider.hostVolume.request.FilesystemUUID || input.Request.PlanSHA256 != result.provider.owner.storage.gate.approval.Scope().PlanSHA256 || input.Request.EscrowControllerKeySHA256 != backupHash(s.public) || input.Request.PBMControllerKeySHA256 != backupHash(s.public) {
		t.Fatal("runner not bound to original inputs")
	}
	if uncertain {
		if len(result.HostEnrollment) != 0 || s.outcome.Receipt != nil || len(s.access.journal.records["verified"].data) != 0 || s.controllerKey != nil {
			t.Fatal("uncertain enrollment retained authority")
		}
	} else {
		if len(raw) == 0 || !bytes.Equal(raw, result.HostEnrollment) || result.provider.phase != "host-enrolled" || s.controllerKey == nil || s.verification.Schema != "HostEnrollmentVerificationV1" {
			t.Fatal("missing verified enrollment")
		}
		for _, kind := range []string{"intent", "sign-intent", "sign-result", "guest", "inputs", "dispatch", "receipt", "outcome", "readback-sign-intent", "readback-sign-result", "readback", "verified"} {
			if len(s.access.journal.records[kind].data) == 0 {
				t.Fatal("missing enrollment record", kind)
			}
		}
		var readback struct {
			Succeeded bool
			Failures  []string
		}
		if json.Unmarshal(s.access.journal.records["readback"].data, &readback) != nil || !readback.Succeeded || len(readback.Failures) != map[bool]int{true: 1, false: 0}[strings.HasSuffix(state.Fault, "-readback-retry")] {
			t.Fatal("readback record does not show the attempts", string(s.access.journal.records["readback"].data))
		}
		var guestFailures struct {
			Failures  []string
			Succeeded bool
		}
		if strings.HasSuffix(state.Fault, "-guest-retry") {
			if json.Unmarshal(s.access.journal.records["guest-failures"].data, &guestFailures) != nil || !guestFailures.Succeeded || len(guestFailures.Failures) != 1 {
				t.Fatal("guest record does not show the failed attempt", string(s.access.journal.records["guest-failures"].data))
			}
		} else if len(s.access.journal.records["guest-failures"].data) != 0 {
			t.Fatal("guest failure recorded without a failure")
		}
	}
	before, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(before, state) != nil || !slices.Contains(state.Events, "enrollment-certificate") || (!uncertain && !slices.Contains(state.Events, "enrollment-readback-certificate")) {
		t.Fatal("fresh certificate not observed")
	}
	if _, err := enrollFixtureHost(t, result); err == nil {
		t.Fatal("enrollment replay")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("enrollment replay mutated provider state")
	}
	if !uncertain {
		verifyConnectedHostSession(t, result, state, path, server)
	}
}

func serveHostEnrollment(raw net.Conn, config *ssh.ServerConfig, pass int, uncertain bool, guest hosttransport.GuestIdentity, payload *hostoperation.SessionEnrollmentInput, receipt *hostoperation.SessionEnrollmentReceipt, observed chan<- hostoperation.RunnerInput) error {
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
		return errors.New("missing enrollment session")
	}
	channel, reqs, err := incoming.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = channel.Close() }()
	exec, ok := <-reqs
	var command struct{ Command string }
	if !ok || exec.Type != "exec" || ssh.Unmarshal(exec.Payload, &command) != nil {
		return errors.New("missing enrollment command")
	}
	command.Command, err = fixtureControlRead(command.Command, conn.Permissions)
	if err != nil {
		return err
	}

	_ = exec.Reply(true, nil)
	data, err := io.ReadAll(io.LimitReader(channel, 3<<20))
	if err != nil {
		return err
	}
	var response []byte
	switch pass {
	case 0:
		if len(data) != 0 || !strings.HasPrefix(command.Command, "/usr/bin/sudo -n -- /opt/") || !strings.HasSuffix(command.Command, "/ctrldb-agent guest-identity") {
			return errors.New("guest query")
		}
		response, _ = json.Marshal(guest)
	case 1:
		if json.Unmarshal(data, payload) != nil {
			return errors.New("enrollment payload")
		}
		var input hostoperation.RunnerInput
		if json.Unmarshal(payload.RunnerInput, &input) != nil {
			return errors.New("runner input")
		}
		observed <- input
		expected := "/usr/bin/sudo -n -- " + inputStack(payload.RunnerInput) + "/.release-" + input.Request.BundleSHA256 + "/ctrldb-agent enroll-session --stack " + inputStack(payload.RunnerInput) + " --session-key-sha256 " + backupHash(payload.PublicKey)
		if command.Command != expected {
			return errors.New("enrollment command")
		}
		if uncertain {
			return nil
		}
		*receipt = hostoperation.SessionEnrollmentReceipt{Schema: "HostSessionEnrollmentResultV1", OperationID: input.Request.OperationID, SessionKeySHA256: backupHash(payload.PublicKey), InputSHA256: backupHash(payload.RunnerInput), BundleSHA256: input.Request.BundleSHA256, RecordedAt: time.Now().UTC(), ExpiresAt: input.Request.ExpiresAt}
		response, _ = json.Marshal(receipt)
	case 2:
		result, _ := json.Marshal(receipt)
		intent := *receipt
		intent.Schema = "HostSessionEnrollmentIntentV1"
		encoded, _ := json.Marshal(intent)
		if len(data) != 0 || !strings.HasSuffix(command.Command, "/ctrldb-agent verify-enrollment --stack "+inputStack(payload.RunnerInput)+" --session-key-sha256 "+backupHash(payload.PublicKey)+" --input-sha256 "+backupHash(payload.RunnerInput)+" --result-sha256 "+backupHash(result)) {
			return errors.New("enrollment verification command")
		}
		response, _ = json.Marshal(hosttransport.EnrollmentVerification{Schema: "HostEnrollmentVerificationV1", SessionKeySHA256: backupHash(payload.PublicKey), InputSHA256: backupHash(payload.RunnerInput), Intent: encoded, Result: result})
	}
	if _, err := channel.Write(append(response, '\n')); err != nil {
		return err
	}
	_, err = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
	return err
}
func inputStack(raw []byte) string {
	input, err := hostoperation.ParseRunnerInput(raw, time.Now().UTC())
	if err != nil {
		return ""
	}
	return input.StackDirectory()
}

func enrollmentSignerFixture(t *testing.T) (crypto.Signer, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return maintenanceOpaqueSigner{public: public, sign: func(message []byte) ([]byte, error) { return ed25519.Sign(private, message), nil }}, backupHash(public)
}

func enrollFixtureHost(t *testing.T, r *approvedDeploymentPrerequisites) ([]byte, error) {
	t.Helper()
	signer, pin := enrollmentSignerFixture(t)
	return r.enrollHost(context.Background(), signer, pin)
}

func TestDeploymentApplyRejectsUnavailableSignerBeforeProvider(t *testing.T) {
	for _, fault := range []string{"missing", "wrong pin", "signing error", "wrong signature", "canceled during signing"} {
		t.Run(fault, func(t *testing.T) {
			client, sdkConfig := testReadClient(t, "valid", 5*time.Second)
			public, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			var signer crypto.Signer = maintenanceOpaqueSigner{public: public, sign: func(message []byte) ([]byte, error) {
				calls++
				switch fault {
				case "signing error":
					return nil, errors.New("private backend diagnostic")
				case "wrong signature":
					return make([]byte, ed25519.SignatureSize), nil
				case "canceled during signing":
					cancel()
				}
				return ed25519.Sign(private, message), nil
			}}
			pin := backupHash(public)
			if fault == "missing" {
				signer = nil
			}
			if fault == "wrong pin" {
				pin = strings.Repeat("0", 64)
			}
			progress := 0
			result, err := client.ApplyApprovedDeployment(ctx, DeploymentApplyOptions{Runtime: runtimeFixturePayload{}, Executable: []byte("x"), Archive: []byte("x"), Key: []byte("x"), Version: "test", ControllerKey: signer, ControllerKeySHA256: pin, Progress: func(string) { progress++ }})
			expectedCalls := 1
			if fault == "missing" || fault == "wrong pin" {
				expectedCalls = 0
			}
			if err == nil || strings.Contains(err.Error(), "private backend") || progress != 0 || len(result.Completed) != 0 || calls != expectedCalls {
				t.Fatal("signer failure escaped preflight", err, calls, progress)
			}
			if _, err := os.Stat(filepath.Join(sdkConfig, "commands.log")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("signer failure reached provider", err)
			}
		})
	}
}

// selectedAlone reports whether go test -run selected exactly this test.
func selectedAlone(t *testing.T) bool {
	f := goflag.Lookup("test.run")
	return f != nil && f.Value.String() == "^"+t.Name()+"$"
}
