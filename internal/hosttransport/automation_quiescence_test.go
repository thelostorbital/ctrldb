// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
)

func quiescenceGrantFixture(t *testing.T) (*hostoperation.SignedBootAuthorization, string, ed25519.PrivateKey) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	layout, err := hostlayout.New("/opt/ctrldb-test", "/srv/example-data")
	if err != nil {
		t.Fatal(err)
	}
	engine, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	resources := hostoperation.BootResourceIdentity{Project: "example-project", ProjectNumber: "123456789012", Zone: "us-central1-a", InstanceName: "example-node", InstanceID: "1234567890123456789", ServiceAccount: "node-sa@example-project.iam.gserviceaccount.com", BootDisk: hostoperation.BootDiskIdentity{Name: "example-boot", ID: "1111111111111111111", DeviceName: "example-boot"}, DataDisk: hostoperation.BootDiskIdentity{Name: "example-data", ID: "2222222222222222222", DeviceName: "example-data"}}
	config := hostoperation.BootConfiguration{Control: hostlock.Target{Project: resources.Project, ProjectNumber: resources.ProjectNumber, Environment: "example", Bucket: "example-control", BucketGeneration: "123456789", BucketCreatedAt: now.Add(-time.Hour)}, PrivateAddress: "10.20.0.2", ReplicaSet: "rsExample", MemberDNS: "mongo.example.internal", Resources: resources, StackDirectory: layout.StackDirectory(), DataMount: layout.DataMount(), FilesystemUUID: "12345678-1234-1234-1234-123456789abc", ManifestSHA256: strings.Repeat("a", 64), BundleSHA256: strings.Repeat("b", 64), EngineSHA256: engine.SHA256(), RuntimeSHA256: hostruntime.CatalogSHA256(), BackupSchedule: hostsystemd.BackupSchedule{Time: "01:00", JitterMinutes: 10}}
	stack, err := host.RenderStack(netip.MustParseAddr(config.PrivateAddress), config.ReplicaSet, layout)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"config/mongod.json", "engine/containerd.toml", "engine/daemon.json", "secrets/mongod-keyfile", "secrets/pbm-agent.yaml", "tls/mongod/ca.pem", "tls/mongod/mongod.pem", "tls/pbm/ca.pem"} {
		digest := strings.Repeat("c", 64)
		switch path {
		case "config/mongod.json":
			digest = bootstrapDigest(stack.MongodJSON())
		case "engine/containerd.toml":
			digest = bootstrapDigest(engine.ContainerdTOML())
		case "engine/daemon.json":
			digest = bootstrapDigest(engine.DaemonJSON())
		}
		config.Files = append(config.Files, hostoperation.BootFileDigest{Path: path, SHA256: digest})
	}
	raw, err := json.Marshal(hostoperation.BootAuthorization{Schema: "HostBootAuthorizationV1", OperationID: "op-0123456789abcdef", ClaimSHA256: strings.Repeat("d", 64), Configuration: config, ProtectionSHA256: strings.Repeat("e", 64), CompletionSHA256: strings.Repeat("f", 64), IssuedAt: now, InstallBefore: now.Add(30 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	grant, err := hostoperation.VerifyBootAuthorization(public, raw, ed25519.Sign(key, raw), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	return grant, bootstrapDigest(public), key
}

func TestAutomationQuiescenceTransportBindsOriginalGrantAndFreshResponse(t *testing.T) {
	grant, pin, _ := quiescenceGrantFixture(t)
	storage := strings.Repeat("e", 64)
	for _, fault := range []string{"", "wrong grant", "bucket replacement", "instance replacement", "storage drift", "negative count", "bad record hash", "stale", "expired", "future", "long validity", "unknown", "duplicate", "trailing", "oversize", "failed exit", "wrong host key", "expired credential", "wrong stack", "wrong enrollment key"} {
		t.Run(fault, func(t *testing.T) {
			conn, access, payload, commands := bootstrapSSH(t, grant.Configuration().BundleSHA256, "quiescence", func(command string) ([]byte, uint32) {
				now := time.Now().UTC()
				config := grant.Configuration()
				report := hostoperation.AutomationQuiescenceObservation{Schema: "HostAutomationQuiescenceV1", AuthorizationSHA256: grant.SHA256(), Control: config.Control, Resources: config.Resources, StorageConfigurationSHA256: storage, RecordsSHA256: strings.Repeat("c", 64), CompletedRuns: 2, ObservedAt: now, ValidUntil: now.Add(20 * time.Second)}
				switch fault {
				case "wrong grant":
					report.AuthorizationSHA256 = strings.Repeat("f", 64)
				case "bucket replacement":
					report.Control.BucketGeneration = "999999999"
				case "instance replacement":
					report.Resources.InstanceID = "999999999"
				case "storage drift":
					report.StorageConfigurationSHA256 = strings.Repeat("f", 64)
				case "negative count":
					report.CompletedRuns = -1
				case "bad record hash":
					report.RecordsSHA256 = "unknown"
				case "stale":
					report.ObservedAt = now.Add(-time.Hour)
				case "expired":
					report.ValidUntil = now.Add(-time.Second)
				case "future":
					report.ObservedAt = now.Add(time.Hour)
				case "long validity":
					report.ValidUntil = now.Add(time.Hour)
				}
				raw, _ := json.Marshal(report)
				switch fault {
				case "unknown":
					raw = append([]byte(`{"extra":true,`), raw[1:]...)
				case "duplicate":
					raw = append([]byte(`{"schema":"foreign",`), raw[1:]...)
				case "trailing":
					raw = append(raw, []byte("{}")...)
				case "oversize":
					raw = bytes.Repeat([]byte("x"), 17000)
				}
				code := uint32(0)
				if fault == "failed exit" {
					code = 1
				}
				return append(raw, '\n'), code
			})
			access.SSH.SessionKeySHA256 = pin
			beforeSSH := false
			switch fault {
			case "wrong enrollment key":
				access.SSH.SessionKeySHA256 = strings.Repeat("f", 64)
				beforeSSH = true
			case "wrong host key":
				access.SSH.HostKey = signer(t).PublicKey()
				beforeSSH = true
			case "expired credential":
				access.SSH.ExpiresAt = time.Now().UTC().Add(-time.Second)
				beforeSSH = true
			case "wrong stack":
				access.SSH.Stack = "/opt/foreign"
				beforeSSH = true
			}
			result, err := InspectAutomationQuiescence(context.Background(), conn, access.SSH, grant, storage)
			if (err == nil) != (fault == "") {
				t.Fatal("quiescence outcome", err)
			}
			if err != nil && result != (AutomationQuiescenceInspection{}) {
				t.Fatal("failed observation retained authority")
			}
			if fault == "" {
				if !result.Matches(grant, storage, time.Now().UTC()) || result.Matches(grant, storage, result.ValidUntil()) || result.Matches(grant, storage, result.ObservedAt().Add(-time.Nanosecond)) {
					t.Fatal("inspection freshness")
				}
			}
			if !beforeSSH {
				if data := <-payload; len(data) != 0 {
					t.Fatal("read-only command sent stdin")
				}
				expected := "/usr/bin/sudo -n -- " + access.SSH.Stack + "/.release-" + access.SSH.ReleaseSHA256 + "/ctrldb-agent inspect-automation-quiescence --stack " + access.SSH.Stack + " --session-key-sha256 " + pin
				if command := <-commands; command != expected {
					t.Fatal("unexpected remote command")
				}
			}
		})
	}
}
