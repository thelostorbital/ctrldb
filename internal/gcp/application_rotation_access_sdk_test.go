// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"golang.org/x/crypto/ssh"
)

// Only provider replies are substituted. Original custody, guarded bucket and
// lock observations, acquisition, stage monitoring, login and signing journals
// cross their production boundaries. No fixture claims live acceptance.
func TestApplicationRotationAccessThroughSDK(t *testing.T) {
	for index, fault := range []string{"none", "growth-certificate-uncertain", "premature-release", "cached-profile-drift", "cached-pin-drift"} {
		t.Run(fault, func(t *testing.T) {
			// Each synthetic cloud has its own original local history. A held
			// acquisition from a previous case must never be rewound or reused.
			base, _, _ := originalRotationAccessFixture(t)
			r := base.review
			r.OperationID = fmt.Sprintf("op-%016x", index+1900)
			raw := growthSourceJSON(t, r)
			a, err := control.PrepareApplicationRotationApproval(raw, r.OperationID, r.Account, backupHash(raw), r.Environment, time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			f := growthReviewFixtureInputs{basis: &diskGrowthBasis{source: base.application.source}, now: time.Now().UTC()}
			c, path := growthControllerStorageSDK(t, f)
			c.clock = func() time.Time { return time.Now().UTC() }
			c.evidenceTTL = time.Minute
			growthControllerCapacitySDK(t, f, path)
			hostKey := growthControllerCredentialSDK(t, f, path)
			state := readRotationAccessSDKState(t, path)
			state.RealClock, state.Fault = true, fault
			if fault == "cached-profile-drift" || fault == "cached-pin-drift" {
				// Keep the five-second reuse window live, with the same monotonic
				// clock on the provider and controller. Set it before ownership
				// starts so background renewal never races a clock replacement.
				// The default slowdown (ten times) keeps the window open for 50
				// real seconds while successive storage writes still get distinct
				// microsecond timestamps, as real Cloud Storage records do; a far
				// slower clock gave two writes the same timestamp and the ownership
				// acquisition correctly refused that history.
				state.RealClock = false
				state.ClockStart, state.WallStart, state.ClockDivisor = time.Now().UTC(), time.Now(), 0
				c.clock = state.now
				c.reuseIdentities()
			}
			if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
				t.Fatal(err)
			}
			h, err := bindOriginalApplicationRotationHistory(base.application, a, c.clock().UTC())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := openReleasedDeploymentStorage(c, a, h.application.source.directory); err == nil {
				t.Fatal("rotation approval alone reopened original storage")
			}
			storage, err := openOriginalApplicationRotationStorage(c, h)
			if err != nil {
				t.Fatal("original rotation storage", err)
			}
			holder := control.BootstrapHolderV1{Account: a.Scope().Account, WorkstationID: "ws-" + strings.Repeat("3", 32), Hostname: "rotation.example.invalid", PID: 4242, SessionID: strings.Repeat("1", 32)}
			owned, err := acquireReleasedDeploymentOwnership(context.Background(), storage, holder, "v0.0.0-test")
			if err != nil {
				t.Fatal("original rotation acquisition", err)
			}
			defer func() { _ = owned.manager.Stop(context.Background()) }()
			if _, err := owned.binding.Observe(context.Background()); err != nil {
				t.Fatal("owned observation", err)
			}
			access, _, _, err := storage.RevalidateLockStore(context.Background(), a, nil, nil)
			if err != nil || !access.freshFor(a, storage.original.original, c.clock().UTC()) {
				t.Fatal("original control access", err)
			}
			access.rotationHistory = nil
			if access.freshFor(a, storage.original.original, c.clock().UTC()) {
				t.Fatal("control access lost its original custody binding")
			}
			if fault == "premature-release" {
				assertRotationAccessReleaseRefused(t, owned, path)
				return
			}
			at := c.clock().UTC()
			journal, err := prepareApplicationRotationCredentialJournal(h.application.source.directory, h, a, at, at.Add(5*time.Minute))
			if err != nil {
				t.Fatal("credential intent", err)
			}
			if fault == "cached-profile-drift" || fault == "cached-pin-drift" {
				s := h.application.source
				if _, err := c.ObserveOSLoginProfile(context.Background(), s.inputs.Account, s.inputs.Project); err != nil {
					t.Fatal("profile cache seed", err)
				}
				target := BootstrapHostKeyTarget{Account: s.inputs.Account, Project: s.inputs.Project, Zone: s.host.Zone, InstanceID: s.host.Instance.ID, Name: s.host.Instance.Name, Nonce: s.inputs.Nonce, CreatedAt: s.host.Instance.CreatedAt}
				if _, err := c.ObserveBootstrapHostKey(context.Background(), target); err != nil {
					t.Fatal("host-key cache seed", err)
				}
				if fault == "cached-profile-drift" {
					scriptResponse(t, state.SDK, "compute_os-login_describe-profile", `{}`, 0)
					if _, err := c.ObserveOSLoginProfile(context.Background(), s.inputs.Account, s.inputs.Project); err != nil {
						t.Fatal("profile reuse fixture is not active", err)
					}
				} else {
					scriptResponse(t, state.SDK, "compute_instances_get-serial-port-output_"+s.host.Instance.ID, `{}`, 0)
					if _, err := c.ObserveBootstrapHostKey(context.Background(), target); err == nil {
						t.Fatal("changed host-key record was accepted")
					}
				}
			}
			credential, issueErr := c.issueApplicationRotationCredential(context.Background(), journal, owned.binding)
			if fault == "none" {
				if issueErr != nil || !credential.matches(h, a, c.clock().UTC()) || !bytes.Equal(credential.access.HostKey.Marshal(), hostKey.PublicKey().Marshal()) {
					t.Fatal("verified credential", issueErr)
				}
				cert, ok := credential.access.Signer.PublicKey().(*ssh.Certificate)
				ca, err := ssh.NewSignerFromKey(ed25519.PrivateKey(state.GrowthCredential.CA))
				if err != nil || !ok {
					t.Fatal("issued certificate", err)
				}
				checker := ssh.CertChecker{Clock: c.clock, IsUserAuthority: func(key ssh.PublicKey) bool { return bytes.Equal(key.Marshal(), ca.PublicKey().Marshal()) }}
				if !checker.IsUserAuthority(cert.SignatureKey) || checker.CheckCert(credential.access.User, cert) != nil {
					t.Fatal("credential was not signed for its admitted user")
				}
			} else if issueErr == nil || credential.access.Signer != nil {
				t.Fatal("unsafe credential became usable")
			}
			wantCertificates := 1
			if fault == "cached-profile-drift" || fault == "cached-pin-drift" {
				wantCertificates = 0
				if len(journal.records["dispatch"].data) != 0 || len(journal.records["result"].data) != 0 {
					t.Fatal("stale cached admission reached signing")
				}
			} else if len(journal.records["result"].data) == 0 {
				t.Fatal("certificate result was not retained")
			}
			before := readRotationAccessSDKState(t, path)
			if _, err := c.issueApplicationRotationCredential(context.Background(), journal, owned.binding); err == nil {
				t.Fatal("certificate dispatched twice")
			}
			if _, err := prepareApplicationRotationCredentialJournal(h.application.source.directory, h, a, at, at.Add(5*time.Minute)); err == nil {
				t.Fatal("credential journal adopted")
			}
			if _, err := openOriginalApplicationRotationStorage(c, h); err == nil {
				t.Fatal("operation storage reopened")
			}
			after := readRotationAccessSDKState(t, path)
			if !sameGrowthRecord(before.Events, after.Events) || rotationAccessCertificateCount(t, after) != wantCertificates {
				t.Fatal("retry changed provider mutation history")
			}
			assertRotationAccessReleaseRefused(t, owned, path)
		})
	}
}

func readRotationAccessSDKState(t *testing.T, path string) storageFactorySDKState {
	t.Helper()
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("provider state", err)
	}
	return state
}

func rotationAccessCertificateCount(t *testing.T, state storageFactorySDKState) int {
	t.Helper()
	count := 0
	for _, event := range state.Events {
		switch event {
		case "growth-certificate":
			count++
		case "renew":
		default:
			t.Fatal("unexpected mutation", event)
		}
	}
	return count
}

func assertRotationAccessReleaseRefused(t *testing.T, owned *releasedDeploymentOwnership, path string) {
	t.Helper()
	storage := owned.storage
	if err := storage.journal.write("deployment-terminal-intent", struct {
		Schema, OperationID, OutcomesSHA256 string
		RecordedAt                          time.Time
	}{"DeploymentTerminalIntentV1", storage.approval.Scope().OperationID, strings.Repeat("a", 64), storage.read.clock().UTC()}); err != nil {
		t.Fatal(err)
	}
	before := readRotationAccessSDKState(t, path)
	if _, err := owned.manager.Release(context.Background()); err == nil {
		t.Fatal("unfinished rotation released through a bare terminal intent")
	}
	after := readRotationAccessSDKState(t, path)
	if !sameGrowthRecord(before.Events, after.Events) {
		t.Fatal("refused release reached provider mutation")
	}
	rotationAccessCertificateCount(t, after)
}

func TestApplicationRotationLoginBypassesEarlierSnapshot(t *testing.T) {
	h, a, _ := originalRotationAccessFixture(t)
	s := h.application.source
	f := growthReviewFixtureInputs{basis: &diskGrowthBasis{source: s}, now: time.Now().UTC()}
	c, path := growthControllerStorageSDK(t, f)
	// Freeze a valid instant so the identity reuse window cannot expire before
	// the deliberately changed provider replies are queried again.
	at := time.Now().UTC()
	c.clock = func() time.Time { return at }
	growthControllerCapacitySDK(t, f, path)
	state := readRotationAccessSDKState(t, path)
	var err error
	h, err = bindOriginalApplicationRotationHistory(h.application, a, at)
	if err != nil {
		t.Fatal("current fixture custody", err)
	}
	if _, err := c.readApplicationRotationLogin(context.Background(), h, a); err != nil {
		t.Fatal("unchanged provider must pass login admission", err)
	}
	c.reuseIdentities()
	common := commandContext{account: a.Scope().Account, project: a.Scope().Project, zone: s.host.Zone}
	vmKey := "compute_instances_describe_" + s.host.Instance.ID + "." + backupHash([]byte("--format=json("+googleInstanceReadbackFields+")"))
	original := growthLoginVMFixture(t, s)
	for _, fault := range []string{"identity", "instance"} {
		t.Run(fault, func(t *testing.T) {
			scriptResponse(t, state.SDK, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`, 0)
			scriptResponse(t, state.SDK, vmKey, string(original), 0)
			// Prime the reuse caches through the same official-client reads.
			primed, err := c.readSDKIdentity(withFreshReads(context.Background()), common)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.readOriginalInstance(withFreshReads(context.Background()), primed, s.host.Zone, s.host.Instance.ID); err != nil {
				t.Fatal(err)
			}
			if fault == "identity" {
				scriptResponse(t, state.SDK, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"987654321","lifecycleState":"ACTIVE"}`, 0)
			} else {
				scriptResponse(t, state.SDK, vmKey, strings.Replace(string(original), `"id":"1001"`, `"id":"9999"`, 1), 0)
			}
			if _, err := c.readApplicationRotationLogin(context.Background(), h, a); err == nil {
				t.Fatal("rotation login reused earlier identity or VM observation")
			}
		})
	}
}
