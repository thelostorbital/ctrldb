// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
)

func bootAuthorizationFixture(t *testing.T) (BootAuthorization, ed25519.PublicKey, ed25519.PrivateKey, time.Time) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	layout, err := hostlayout.New("/opt/ctrldb-example", "/srv/example-data")
	if err != nil {
		t.Fatal(err)
	}
	engine, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	b := BootConfiguration{PrivateAddress: "10.20.0.2", ReplicaSet: "rsExample", MemberDNS: "mongo.example.internal", Resources: bootIdentityFixture(), StackDirectory: layout.StackDirectory(), DataMount: layout.DataMount(), FilesystemUUID: "12345678-1234-1234-1234-123456789abc", ManifestSHA256: strings.Repeat("a", 64), BundleSHA256: strings.Repeat("b", 64), EngineSHA256: engine.SHA256(), RuntimeSHA256: hostruntime.CatalogSHA256(), BackupSchedule: hostsystemd.BackupSchedule{Time: "01:00", JitterMinutes: 10}}
	b.Control = hostlock.Target{Project: b.Resources.Project, ProjectNumber: b.Resources.ProjectNumber, Environment: "example", Bucket: "example-control", BucketGeneration: "123456789", BucketCreatedAt: now.Add(-time.Minute)}
	stack, err := host.RenderStack(netip.MustParseAddr(b.PrivateAddress), b.ReplicaSet, layout)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range bootFilePaths() {
		digest := strings.Repeat("c", 64)
		var data []byte
		switch path {
		case "config/mongod.json":
			data = stack.MongodJSON()
		case "engine/containerd.toml":
			data = engine.ContainerdTOML()
		case "engine/daemon.json":
			data = engine.DaemonJSON()
		}
		if data != nil {
			sum := sha256.Sum256(data)
			digest = hex.EncodeToString(sum[:])
		}
		b.Files = append(b.Files, BootFileDigest{path, digest})
	}
	return BootAuthorization{"HostBootAuthorizationV1", "op-0123456789abcdef", strings.Repeat("d", 64), b, strings.Repeat("e", 64), strings.Repeat("f", 64), now, now.Add(30 * time.Second)}, pub, key, now
}
func signBootFixture(t *testing.T, grant BootAuthorization, key ed25519.PrivateKey) ([]byte, []byte) {
	t.Helper()
	raw, err := json.Marshal(grant)
	if err != nil {
		t.Fatal(err)
	}
	return raw, ed25519.Sign(key, raw)
}
func TestBootAuthorizationSeparatesActivationDeadlineFromDurableConfiguration(t *testing.T) {
	grant, pub, key, now := bootAuthorizationFixture(t)
	raw, sig := signBootFixture(t, grant, key)
	proof, err := VerifyBootAuthorization(pub, raw, sig, now)
	if err != nil || !proof.InstallableAt(now) || !proof.InstallableAt(grant.InstallBefore.Add(-time.Nanosecond)) || proof.InstallableAt(grant.InstallBefore) || proof.InstallableAt(now.Add(-time.Nanosecond)) {
		t.Fatal("incorrect activation window", err)
	}
	later := now.Add(365 * 24 * time.Hour)
	retained, err := VerifyBootAuthorization(pub, raw, sig, later)
	if err != nil || retained.InstallableAt(later) {
		t.Fatal("durable configuration lost or stale initial activation admitted", err)
	}
	keySum := sha256.Sum256(pub)
	if retained.SessionKeySHA256() != hex.EncodeToString(keySum[:]) || (*SignedBootAuthorization)(nil).SessionKeySHA256() != "" {
		t.Fatal("incorrect enrollment key pin")
	}
	sum := sha256.Sum256(raw)
	if retained.SHA256() != hex.EncodeToString(sum[:]) {
		t.Fatal("wrong signed document binding")
	}
	// A boot guard still needs independent activation, fence, resource, volume,
	// runtime and TLS verification; this test proves no live boot acceptance.
}
func TestBootAuthorizationRejectsSignedUnsupportedConfiguration(t *testing.T) {
	for _, fault := range []string{"purpose", "operation", "claim", "protection", "completion", "future", "zero time", "empty window", "long window", "project", "disk ID", "stack", "mount", "filesystem", "manifest", "bundle", "engine", "runtime", "missing file", "extra file", "file order", "file path", "file hash", "daemon configuration", "containerd configuration", "CA mismatch", "public address", "noncanonical address", "replica set", "member DNS", "mongo configuration", "changed private address"} {
		t.Run(fault, func(t *testing.T) {
			grant, pub, key, now := bootAuthorizationFixture(t)
			switch fault {
			case "public address":
				grant.Configuration.PrivateAddress = "192.0.2.1"
			case "noncanonical address":
				grant.Configuration.PrivateAddress = "::ffff:10.20.0.2"
			case "replica set":
				grant.Configuration.ReplicaSet = "invalid replica"
			case "member DNS":
				grant.Configuration.MemberDNS = "*.example.internal"
			case "mongo configuration":
				grant.Configuration.Files[0].SHA256 = strings.Repeat("0", 64)
			case "changed private address":
				grant.Configuration.PrivateAddress = "10.20.0.3"
			case "purpose":
				grant.Schema = "HostInitializationAdmissionV1"
			case "operation":
				grant.OperationID = "other"
			case "claim":
				grant.ClaimSHA256 = "bad"
			case "protection":
				grant.ProtectionSHA256 = ""
			case "completion":
				grant.CompletionSHA256 = ""
			case "future":
				grant.IssuedAt = now.Add(time.Second)
			case "zero time":
				grant.IssuedAt = time.Time{}
			case "empty window":
				grant.InstallBefore = now
			case "long window":
				grant.InstallBefore = now.Add(30*time.Second + time.Nanosecond)
			case "project":
				grant.Configuration.Resources.Project = "foreign-project"
			case "disk ID":
				grant.Configuration.Resources.DataDisk.ID = grant.Configuration.Resources.BootDisk.ID
			case "stack":
				grant.Configuration.StackDirectory = "/opt/../foreign"
			case "mount":
				grant.Configuration.DataMount = grant.Configuration.StackDirectory
			case "filesystem":
				grant.Configuration.FilesystemUUID = "00000000-0000-0000-0000-000000000000"
			case "manifest":
				grant.Configuration.ManifestSHA256 = "bad"
			case "bundle":
				grant.Configuration.BundleSHA256 = "bad"
			case "engine":
				grant.Configuration.EngineSHA256 = strings.Repeat("0", 64)
			case "runtime":
				grant.Configuration.RuntimeSHA256 = strings.Repeat("0", 64)
			case "missing file":
				grant.Configuration.Files = grant.Configuration.Files[:7]
			case "extra file":
				grant.Configuration.Files = append(grant.Configuration.Files, grant.Configuration.Files[0])
			case "file order":
				grant.Configuration.Files[0], grant.Configuration.Files[1] = grant.Configuration.Files[1], grant.Configuration.Files[0]
			case "file path":
				grant.Configuration.Files[0].Path = "../foreign"
			case "file hash":
				grant.Configuration.Files[0].SHA256 = "bad"
			case "daemon configuration":
				grant.Configuration.Files[2].SHA256 = strings.Repeat("0", 64)
			case "containerd configuration":
				grant.Configuration.Files[1].SHA256 = strings.Repeat("0", 64)
			case "CA mismatch":
				grant.Configuration.Files[7].SHA256 = strings.Repeat("0", 64)
			}
			raw, sig := signBootFixture(t, grant, key)
			if proof, err := VerifyBootAuthorization(pub, raw, sig, now); err != errBootAuthorization || proof != nil {
				t.Fatal("unsupported signed configuration accepted", fault)
			}
		})
	}
}
func TestBootAuthorizationRequiresCanonicalBytesAndIndependentKey(t *testing.T) {
	for _, fault := range []string{"signature", "key", "duplicate", "unknown", "case", "null", "trailing", "whitespace", "oversize"} {
		t.Run(fault, func(t *testing.T) {
			grant, pub, key, now := bootAuthorizationFixture(t)
			raw, _ := signBootFixture(t, grant, key)
			switch fault {
			case "duplicate":
				raw = append([]byte(`{"schema":"HostBootAuthorizationV1",`), raw[1:]...)
			case "unknown":
				raw = append([]byte(`{"publicKey":"untrusted",`), raw[1:]...)
			case "case":
				raw = []byte(strings.Replace(string(raw), `"schema"`, `"Schema"`, 1))
			case "null":
				raw = []byte(strings.Replace(string(raw), `"claimSHA256":"`+grant.ClaimSHA256+`"`, `"claimSHA256":null`, 1))
			case "trailing":
				raw = append(raw, []byte(`{}`)...)
			case "whitespace":
				raw = append(raw, '\n')
			case "oversize":
				raw = []byte(strings.Repeat("x", (16<<10)+1))
			}
			sig := ed25519.Sign(key, raw)
			if fault == "signature" {
				sig[0] ^= 1
			}
			if fault == "key" {
				var err error
				pub, _, err = ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
			}
			if proof, err := VerifyBootAuthorization(pub, raw, sig, now); err != errBootAuthorization || proof != nil {
				t.Fatal("untrusted boot document accepted", fault)
			}
		})
	}
}

func TestBootAuthorizationRequiresOriginalControlIdentity(t *testing.T) {
	for _, fault := range []string{"missing", "project", "project number", "generation", "creation", "future creation", "environment", "bucket path"} {
		t.Run(fault, func(t *testing.T) {
			grant, pub, key, now := bootAuthorizationFixture(t)
			switch fault {
			case "missing":
				grant.Configuration.Control = hostlock.Target{}
			case "project":
				grant.Configuration.Control.Project = "other-project"
			case "project number":
				grant.Configuration.Control.ProjectNumber = "999999999999"
			case "generation":
				grant.Configuration.Control.BucketGeneration = "0"
			case "creation":
				grant.Configuration.Control.BucketCreatedAt = time.Time{}
			case "future creation":
				grant.Configuration.Control.BucketCreatedAt = grant.IssuedAt.Add(time.Nanosecond)
			case "environment":
				grant.Configuration.Control.Environment = "../foreign"
			case "bucket path":
				grant.Configuration.Control.Bucket = "example-control/foreign"
			}
			raw, signature := signBootFixture(t, grant, key)
			if proof, err := VerifyBootAuthorization(pub, raw, signature, now); err == nil || proof != nil {
				t.Fatal("invalid control identity accepted")
			}
		})
	}
}
func TestBootAuthorizationRetainsImmutableInputs(t *testing.T) {
	grant, pub, key, now := bootAuthorizationFixture(t)
	raw, sig := signBootFixture(t, grant, key)
	proof, err := VerifyBootAuthorization(pub, raw, sig, now)
	if err != nil {
		t.Fatal(err)
	}
	digest := proof.SHA256()
	clear(raw)
	clear(sig)
	clear(pub)
	copy := proof.Configuration()
	copy.Files[0].SHA256 = "changed"
	copy.Resources.DataDisk.ID = "changed"
	if !proof.InstallableAt(now) || proof.SHA256() != digest || proof.Configuration().Files[0] != grant.Configuration.Files[0] || proof.Configuration().Resources != grant.Configuration.Resources {
		t.Fatal("caller mutated verified boot configuration")
	}
	zero := new(SignedBootAuthorization)
	if zero.InstallableAt(now) || zero.SHA256() != "" {
		t.Fatal("zero authorization acquired state")
	}
	var missing *SignedBootAuthorization
	if missing.InstallableAt(now) || missing.SHA256() != "" || len(missing.Configuration().Files) != 0 {
		t.Fatal("nil authorization acquired state")
	}
}
