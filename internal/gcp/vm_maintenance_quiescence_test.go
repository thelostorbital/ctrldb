// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"golang.org/x/crypto/ssh"
)

func originalMaintenanceQuiescenceConnection(t *testing.T, signer ssh.Signer, b *diskGrowthBasis, completed int) net.Conn {
	t.Helper()
	return growthInspectionConnection(t, signer, func(command string) []byte {
		expected := "/usr/bin/sudo -n -- " + b.source.inputs.StackDirectory + "/.release-" + b.source.inputs.Executor.BundleSHA256 + "/ctrldb-agent inspect-automation-quiescence --stack " + b.source.inputs.StackDirectory + " --session-key-sha256 " + b.boot.grant.SessionKeySHA256()
		parts := strings.SplitN(command, " && ", 2)
		if len(parts) != 2 || !strings.HasPrefix(parts[0], "/usr/bin/sudo -n -- ") || !strings.Contains(parts[0], "/ctrldb-agent control-read --target ") || parts[1] != expected {
			t.Error("unexpected native inspection command")
			return nil
		}
		encoded := parts[0][strings.LastIndex(parts[0], " ")+1:]
		rawTarget, err := base64.StdEncoding.DecodeString(encoded)
		var target hosttransport.ControlReadTarget
		cfg := b.boot.grant.Configuration()
		want := hosttransport.ControlReadTarget{Control: cfg.Control, InstanceID: b.source.host.Instance.ID, Instance: b.source.host.Instance.Name, Zone: b.source.host.Zone, ServiceAccount: cfg.Resources.ServiceAccount}
		if err != nil || json.Unmarshal(rawTarget, &target) != nil || target != want {
			t.Error("missing exact attached-identity preflight")
			return nil
		}
		now := time.Now().UTC()
		report := hostoperation.AutomationQuiescenceObservation{Schema: "HostAutomationQuiescenceV1", AuthorizationSHA256: b.boot.grant.SHA256(), Control: cfg.Control, Resources: cfg.Resources, StorageConfigurationSHA256: b.boot.storage.SHA256(), RecordsSHA256: strings.Repeat("a", 64), CompletedRuns: completed, ObservedAt: now, ValidUntil: now.Add(30 * time.Second)}
		rawReport, _ := json.Marshal(report)
		return rawReport
	})
}

func TestOriginalVMMaintenanceQuiescenceIsAuthenticatedPreviewOnly(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	f := growthReviewFixture(t)
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	cfg := f.basis.boot.grant.Configuration()
	controlTarget := hosttransport.ControlReadTarget{Control: cfg.Control, InstanceID: f.basis.source.host.Instance.ID, Instance: f.basis.source.host.Instance.Name, Zone: f.basis.source.host.Zone, ServiceAccount: cfg.Resources.ServiceAccount}
	// The race fixture can take longer than the credential window to construct.
	// Issue the synthetic credential after all historical records are prepared.
	access := hosttransport.Request{SessionKeySHA256: f.basis.boot.grant.SessionKeySHA256(), User: "operator", Stack: f.basis.source.inputs.StackDirectory, ReleaseSHA256: f.basis.source.inputs.Executor.BundleSHA256, HostKey: signer.PublicKey(), Signer: signer, ExpiresAt: time.Now().UTC().Add(50 * time.Second).Truncate(time.Second), ControlRead: &controlTarget}
	for _, fault := range []string{"none", "no completed backup", "missing control target", "foreign control target", "wrong session", "wrong stack", "wrong release", "bad key", "identity before", "identity after", "stale profile", "old profile", "wrong profile", "stale pin", "old pin", "wrong pin", "connect error", "cancel before", "cancel during", "basis changed", "rehearsal expired"} {
		t.Run(fault, func(t *testing.T) {
			b := *f.basis
			recovery := *b.recovery
			b.recovery = &recovery
			candidate := access
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "cancel before" {
				cancel()
			}
			switch fault {
			case "missing control target":
				candidate.ControlRead = nil
			case "foreign control target":
				wrong := controlTarget
				wrong.InstanceID = "999"
				candidate.ControlRead = &wrong
			case "wrong session":
				candidate.SessionKeySHA256 = strings.Repeat("f", 64)
			case "wrong stack":
				candidate.Stack = "/opt/foreign"
			case "wrong release":
				candidate.ReleaseSHA256 = strings.Repeat("f", 64)
			case "bad key":
				candidate.HostKey = nil
			case "rehearsal expired":
				recovery.validUntil = time.Now().UTC().Add(-time.Second)
			}
			identities, connections := 0, 0
			result, err := observeOriginalVMMaintenanceQuiescence(ctx, &b, candidate, func() time.Time { return time.Now().UTC() }, growthGuestReads{
				identity: func(context.Context) (string, error) {
					identities++
					if fault == "identity before" || fault == "identity after" && identities == 2 {
						return "999", nil
					}
					return b.source.number, nil
				},
				profile: func(context.Context) (OSLoginIdentity, error) {
					at := time.Now().UTC()
					p := OSLoginIdentity{account: b.source.inputs.Account, project: b.source.inputs.Project, username: access.User, digest: strings.Repeat("a", 64), observedAt: at, validUntil: access.ExpiresAt}
					switch fault {
					case "stale profile":
						p.validUntil = at
					case "old profile":
						p.observedAt = at.Add(-time.Hour)
					case "wrong profile":
						p.username = "foreign"
					}
					return p, nil
				},
				pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
					at := time.Now().UTC()
					p := BootstrapHostKeyObservation{target: target, public: signer.PublicKey().Marshal(), observedAt: at, validUntil: access.ExpiresAt}
					switch fault {
					case "stale pin":
						p.validUntil = at
					case "old pin":
						p.observedAt = at.Add(-time.Hour)
					case "wrong pin":
						p.target.InstanceID = "999"
					case "cancel during":
						cancel()
					case "basis changed":
						b.sourceSHA = ""
					}
					return p, nil
				},
				connect: func(context.Context) (net.Conn, error) {
					connections++
					if fault == "connect error" {
						return nil, errors.New("unavailable")
					}
					completed := 1
					if fault == "no completed backup" {
						completed = 0
					}
					return originalMaintenanceQuiescenceConnection(t, signer, &b, completed), nil
				},
			})
			if fault == "none" {
				if err != nil || identities != 2 || connections != 1 || !result.current(&b, time.Now().UTC()) || result.RecordsSHA256() != strings.Repeat("a", 64) {
					t.Fatal("authenticated original service ledger preview missing", err)
				}
				raw := result.JSON()
				raw[0] = '!'
				if result.JSON()[0] != '{' {
					t.Fatal("guest report alias")
				}
			} else if err == nil || result.current(&b, time.Now().UTC()) {
				t.Fatal("untrusted host ledger accepted", fault)
			}
			if connections != 0 && fault != "none" && fault != "no completed backup" && fault != "identity after" && fault != "connect error" {
				t.Fatal("connected before provider admission", fault)
			}
		})
	}
}

func TestReadOriginalVMMaintenanceQuiescenceRefusesInvalidBasisBeforeSDK(t *testing.T) {
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	if _, err := c.readOriginalVMMaintenanceQuiescence(context.Background(), nil, hosttransport.Request{}); err == nil || len(commandLog(t, sdk)) != 0 {
		t.Fatal("missing original basis dispatched provider")
	}
}
