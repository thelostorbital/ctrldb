// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hosttransport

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

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func applicationTransportFixture(t *testing.T) (*hostoperation.SignedBootAuthorization, host.AccessConfiguration, hostoperation.AccessReceipt) {
	t.Helper()
	grant, desired, receipt, _ := applicationTransportKeyFixture(t)
	return grant, desired, receipt
}

func applicationTransportKeyFixture(t *testing.T) (*hostoperation.SignedBootAuthorization, host.AccessConfiguration, hostoperation.AccessReceipt, ed25519.PrivateKey) {
	t.Helper()
	grant, _, key := quiescenceGrantFixture(t)
	raw, err := os.ReadFile("../config/testdata/manifest-v1alpha1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if json.Unmarshal(doc.JSON(), &wire) != nil {
		t.Fatal("manifest")
	}
	spec := wire["spec"].(map[string]any)
	spec["host"].(map[string]any)["secretsEscrow"].(map[string]any)["secretPrefix"] = "ctrldb-staging-escrow-"
	spec["host"].(map[string]any)["bootDisk"].(map[string]any)["imageFamily"] = "ubuntu-2204-lts"
	spec["gcp"].(map[string]any)["networkProvisioning"] = map[string]any{"cidr": "10.20.0.0/24", "router": "ctrldb-staging-router", "nat": "ctrldb-staging-nat"}
	spec["topology"].(map[string]any)["target"] = "single-member"
	spec["mongodb"].(map[string]any)["imageDigest"] = strings.SplitN(host.MongoImage, "@", 2)[1]
	spec["pbm"].(map[string]any)["imageDigest"] = strings.SplitN(host.PBMImage, "@", 2)[1]
	raw, _ = json.Marshal(wire)
	doc, err = config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	desired, err := host.RenderProvisionedAccess(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := grant.Configuration()
	c.ManifestSHA256 = cfg.Revision()
	c.Control.Environment = cfg.Environment()
	at := time.Now().UTC().Add(-time.Hour)
	boot := hostoperation.BootAuthorization{Schema: "HostBootAuthorizationV1", OperationID: "op-0123456789abcdef", ClaimSHA256: strings.Repeat("d", 64), Configuration: c, ProtectionSHA256: strings.Repeat("e", 64), CompletionSHA256: strings.Repeat("f", 64), IssuedAt: at, InstallBefore: at.Add(30 * time.Second)}
	raw, _ = json.Marshal(boot)
	grant, err = hostoperation.VerifyBootAuthorization(key.Public().(ed25519.PublicKey), raw, ed25519.Sign(key, raw), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	receipt := hostoperation.AccessReceipt{Schema: "HostAccessWriteV3", ClaimSHA256: boot.ClaimSHA256, ConfigurationSHA256: desired.SHA256(), ProtectionSHA256: strings.Repeat("e", 64), StartedAt: at.Add(-time.Second), Complete: true, Profiles: []hostoperation.AccessProfileReceipt{}}
	for i, p := range desired.Profiles() {
		a := hostmongo.ApplicationUserState{User: p.User, AuthDB: "admin", UserID: fmt.Sprintf("%032x", i+1), OperationID: boot.OperationID, State: "active", DocumentSHA256: strings.Repeat("a", 64), ObservedAt: at}
		b := a
		b.User = p.StandbyUser
		b.UserID = fmt.Sprintf("%032x", i+100)
		b.State = "authorizationLocked"
		receipt.Profiles = append(receipt.Profiles, hostoperation.AccessProfileReceipt{Profile: p.Name, User: p.User, Created: true, Identity: a, Standby: b})
	}
	return grant, desired, receipt, key
}
func applicationTransportReport(grant *hostoperation.SignedBootAuthorization, d host.AccessConfiguration, r hostoperation.AccessReceipt) hostoperation.ApplicationUsersObservation {
	now := time.Now().UTC()
	raw, _ := json.Marshal(r)
	o := hostoperation.ApplicationUsersObservation{Schema: "HostApplicationUsersV1", AuthorizationSHA256: grant.SHA256(), ConfigurationSHA256: d.SHA256(), OriginalReceiptSHA256: bootstrapDigest(raw), Resources: grant.Configuration().Resources, ObservedAt: now, ValidUntil: now.Add(10 * time.Second), Pairs: []hostoperation.ApplicationPairObservation{}}
	for _, p := range r.Profiles {
		a, b := p.Identity, p.Standby
		a.ObservedAt = now
		b.ObservedAt = now
		count := func(user string) hostmongo.ApplicationConnections {
			return hostmongo.ApplicationConnections{ReplicaSet: grant.Configuration().ReplicaSet, Node: grant.Configuration().MemberDNS, User: user, AuthDB: "admin", StartedAt: now, ObservedAt: now}
		}
		o.Pairs = append(o.Pairs, hostoperation.ApplicationPairObservation{Profile: p.Profile, OriginalA: p.Identity, OriginalB: p.Standby, A: a, B: b, ConnectionsA: count(a.User), ConnectionsB: count(b.User)})
	}
	return o
}
func TestApplicationUsersTransportPinsCommandHistoryAndCompleteReply(t *testing.T) {
	grant, desired, original := applicationTransportFixture(t)
	for _, fault := range []string{"none", "snapshot-original", "receipt", "uuid", "stale", "foreign-resource", "unknown", "duplicate", "no-newline", "oversize", "failed-exit", "foreign-target", "wrong-session", "wrong-stack", "expired-access", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			candidate := original
			candidate.Profiles = append([]hostoperation.AccessProfileReceipt(nil), original.Profiles...)
			conn, access, payload, commands := bootstrapSSH(t, grant.Configuration().BundleSHA256, "application", func(string) ([]byte, uint32) {
				o := applicationTransportReport(grant, desired, original)
				if fault == "snapshot-original" {
					candidate.Profiles[0].Identity.UserID = strings.Repeat("f", 32)
				}
				switch fault {
				case "receipt":
					o.OriginalReceiptSHA256 = strings.Repeat("f", 64)
				case "uuid":
					o.Pairs[0].A.UserID = strings.Repeat("f", 32)
				case "stale":
					o.ObservedAt = o.ObservedAt.Add(-time.Minute)
				case "foreign-resource":
					o.Resources.InstanceID = "999"
				}
				raw, _ := json.Marshal(o)
				code := uint32(0)
				switch fault {
				case "unknown":
					raw = append([]byte(`{"extra":true,`), raw[1:]...)
				case "duplicate":
					raw = append([]byte(`{"schema":"HostApplicationUsersV1",`), raw[1:]...)
				case "oversize":
					raw = bytes.Repeat([]byte(" "), 128<<10+1)
				case "failed-exit":
					code = 1
				}
				if fault != "no-newline" {
					raw = append(raw, '\n')
				}
				return raw, code
			})
			c := grant.Configuration()
			access.SSH.SessionKeySHA256 = grant.SessionKeySHA256()
			access.SSH.ControlRead = &ControlReadTarget{Control: c.Control, InstanceID: c.Resources.InstanceID, Instance: c.Resources.InstanceName, Zone: c.Resources.Zone, ServiceAccount: c.Resources.ServiceAccount}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			preflight := false
			switch fault {
			case "foreign-target":
				access.SSH.ControlRead.InstanceID = "999"
				preflight = true
			case "wrong-session":
				access.SSH.SessionKeySHA256 = strings.Repeat("f", 64)
				preflight = true
			case "wrong-stack":
				access.SSH.Stack = "/opt/foreign"
				preflight = true
			case "expired-access":
				access.SSH.ExpiresAt = time.Now().UTC().Add(-time.Second)
				preflight = true
			case "canceled":
				cancel()
				preflight = true
			}
			got, err := InspectApplicationUsers(ctx, conn, access.SSH, grant, desired, candidate)
			if (err == nil) != (fault == "none" || fault == "snapshot-original") {
				t.Fatal("inspection outcome", fault, err)
			}
			if err != nil && got.JSON() != nil {
				t.Fatal("failed evidence retained")
			}
			if preflight {
				select {
				case <-commands:
					t.Fatal("invalid preflight dispatched")
				default:
				}
				return
			}
			if sent := <-payload; len(sent) != 0 {
				t.Fatal("unexpected stdin")
			}
			command := <-commands
			raw, _ := json.Marshal(original)
			want := "/ctrldb-agent inspect-application-users --stack " + access.SSH.Stack + " --session-key-sha256 " + grant.SessionKeySHA256() + " --access-receipt-sha256 " + bootstrapDigest(raw)
			if !strings.HasSuffix(command, want) || !strings.Contains(command, "/ctrldb-agent control-read --target ") {
				t.Fatal("unexpected command")
			}
			if fault == "none" || fault == "snapshot-original" {
				if !got.Matches(grant, desired, original, time.Now().UTC()) || got.Matches(grant, desired, original, got.ValidUntil()) {
					t.Fatal("result not bounded")
				}
				raw := got.JSON()
				raw[0] = '!'
				if got.JSON()[0] != '{' {
					t.Fatal("aliased result")
				}
			}
		})
	}
}
