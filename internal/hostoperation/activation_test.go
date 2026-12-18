// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
)

const activationSecret = "synthetic-private-file"

// activationFixture enrolls an admitted claim and writes protected boot files
// whose derivable digests match the original request.
func activationFixture(t *testing.T) (enrolledClaim, *InitializedHost, BootAuthorization) {
	t.Helper()
	sum := sha256.Sum256([]byte(activationSecret))
	f := enrolledClaimFixture(t, hex.EncodeToString(sum[:]))
	grant := f.grant(t)
	c := grant.Configuration
	layout, err := hostlayout.New(c.StackDirectory, c.DataMount)
	if err != nil {
		t.Fatal(err)
	}
	stack, err := host.RenderStack(f.validated.address, f.request.ReplicaSet, layout)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"config", "engine", "secrets", "tls", "tls/mongod", "tls/pbm"} {
		if err := f.root.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
	}
	for i, file := range grant.Configuration.Files {
		data := []byte(activationSecret)
		switch file.Path {
		case "config/mongod.json":
			data = stack.MongodJSON()
		case "engine/containerd.toml":
			data = f.validated.engine.ContainerdTOML()
		case "engine/daemon.json":
			data = f.validated.engine.DaemonJSON()
		}
		digest := sha256.Sum256(data)
		grant.Configuration.Files[i].SHA256 = hex.EncodeToString(digest[:])
		if err := f.root.WriteFile(file.Path, data, 0400); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{"tls/mongod", "tls/pbm"} {
		if err := f.root.Chmod(dir, 0500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.root.Chmod(dir, 0700) })
	}
	return f, &InitializedHost{claim: f.claim}, grant
}

// automationFor is the verified receipt for the exact grant document and pin.
func automationFor(document []byte, pin string) hostsystemd.AutomationReceipt {
	var grant BootAuthorization
	_ = json.Unmarshal(document, &grant)
	units, _ := grantAutomation(grant.Configuration, pin)
	return hostsystemd.AutomationReceipt{Schema: "HostAutomationUnitsV1", UnitsSHA256: units.SHA256(), Manager: ":1.7", Written: units.Names(), Changes: []hostsystemd.UnitFileChange{}, ReplyAccepted: true, Started: units.Timers(), Verified: true, ObservedAt: time.Now().UTC()}
}

// installerFixture drives the authority exactly as hostsystemd's
// InstallAutomation does, with optional boundary faults.
type installerFixture struct {
	fault string
	calls int
}

func (f *installerFixture) install(ctx context.Context, b hostsystemd.AutomationAuthority, units hostsystemd.AutomationUnits) (hostsystemd.AutomationReceipt, error) {
	f.calls++
	m := hostsystemd.AutomationReceipt{Schema: "HostAutomationUnitsV1", UnitsSHA256: units.SHA256(), Manager: ":1.7", Written: []string{}, Changes: []hostsystemd.UnitFileChange{}, Started: []string{}, ObservedAt: time.Now().UTC()}
	if f.fault == "foreign units" {
		m.UnitsSHA256 = strings.Repeat("f", 64)
	}
	if b.BeforeAutomation(ctx, m) != nil || b.Revalidate(ctx) != nil {
		return m, errors.New("automation refused")
	}
	m.Written, m.ReplyAccepted = units.Names(), f.fault != "rejected reply"
	if b.RecordAutomation(ctx, m) != nil || !m.ReplyAccepted {
		return m, errors.New("enablement uncertain")
	}
	m.Started = units.Timers()
	if f.fault == "timers unverified" {
		return m, nil
	}
	m.Verified = true
	if b.RecordAutomation(ctx, m) != nil {
		return m, errors.New("automation unrecorded")
	}
	return m, nil
}

func TestActivationProposesDigestsAndInstallsOneSelfVerifiedGrant(t *testing.T) {
	f, state, grant := activationFixture(t)
	ready, err := state.activationReady()
	if err != nil || ready.ClaimSHA256 != f.claim.Digest() || len(ready.Files) != len(grant.Configuration.Files) {
		t.Fatal("activation proposal", err)
	}
	for i, file := range ready.Files {
		if file != grant.Configuration.Files[i] {
			t.Fatal("host digest differs from protected file", file.Path)
		}
	}
	raw, sig := signBootFixture(t, grant, f.key)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	installer := &installerFixture{}
	result, err := state.activate(context.Background(), f.public, raw, sig, uid, gid, priorBootID, installer.install)
	sum := sha256.Sum256(raw)
	if err != nil || result.ClaimSHA256 != f.claim.Digest() || result.AuthorizationSHA256 != hex.EncodeToString(sum[:]) || installer.calls != 1 {
		t.Fatal("activation", err)
	}
	pin := keyPin(f.public)
	if !VerifyActivationResult(result, f.claim.Digest(), raw, pin, time.Now().UTC()) || VerifyActivationResult(result, f.claim.Digest(), raw2Placeholder(raw), pin, time.Now().UTC()) || VerifyActivationResult(result, f.claim.Digest(), raw, strings.Repeat("e", 64), time.Now().UTC()) {
		t.Fatal("activation result not bound to the exact grant and pin")
	}
	unverified := result
	unverified.Automation.Verified = false
	if VerifyActivationResult(unverified, f.claim.Digest(), raw, pin, time.Now().UTC()) {
		t.Fatal("activation accepted without verified timers")
	}
	if info, err := f.root.Lstat("automation"); err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatal("automation record directory not prepared")
	}
	dirs, err := openGraceWorkerDirectories(f.root)
	if err != nil {
		t.Fatal("activation did not prepare private grace records", err)
	}
	dirs.close()
	for _, name := range []string{"activation.automation.intent.json", "activation.automation.01.json", "activation.automation.02.json"} {
		if _, err := f.root.Lstat(name); err != nil {
			t.Fatal("boot enablement evidence missing", name)
		}
	}
	if proof, _, err := loadEnrolledBoot(f.root, f.pin, time.Now().UTC()); err != nil || proof.SHA256() != result.AuthorizationSHA256 {
		t.Fatal("installed grant not loadable", err)
	}
	// Create-only: a second, otherwise valid grant never replaces the first.
	second := grant
	second.IssuedAt = time.Now().UTC()
	second.InstallBefore = second.IssuedAt.Add(30 * time.Second)
	raw2, sig2 := signBootFixture(t, second, f.key)
	second2 := &installerFixture{}
	if _, err := state.activate(context.Background(), f.public, raw2, sig2, uid, gid, priorBootID, second2.install); err == nil || second2.calls != 0 {
		t.Fatal("activation replaced an installed grant")
	}
	installed, err := f.root.ReadFile(bootAuthorizationName)
	if err != nil || string(installed) != string(raw) {
		t.Fatal("installed grant changed")
	}
}

func TestActivationRefusesUnboundGrantWithoutWriting(t *testing.T) {
	cases := map[string]func(*testing.T, enrolledClaim, *BootAuthorization) (ed25519.PublicKey, ed25519.PrivateKey){
		"foreign environment": func(t *testing.T, f enrolledClaim, g *BootAuthorization) (ed25519.PublicKey, ed25519.PrivateKey) {
			g.Configuration.Control.Environment = "foreign-environment"
			return f.public, f.key
		},
		"foreign claim": func(t *testing.T, f enrolledClaim, g *BootAuthorization) (ed25519.PublicKey, ed25519.PrivateKey) {
			g.ClaimSHA256 = strings.Repeat("0", 64)
			return f.public, f.key
		},
		"foreign key": func(t *testing.T, f enrolledClaim, g *BootAuthorization) (ed25519.PublicKey, ed25519.PrivateKey) {
			public, key, _ := ed25519.GenerateKey(rand.Reader)
			return public, key
		},
		"expired window": func(t *testing.T, f enrolledClaim, g *BootAuthorization) (ed25519.PublicKey, ed25519.PrivateKey) {
			g.IssuedAt = time.Now().UTC().Add(-time.Minute)
			g.InstallBefore = g.IssuedAt.Add(30 * time.Second)
			return f.public, f.key
		},
		"other filesystem": func(t *testing.T, f enrolledClaim, g *BootAuthorization) (ed25519.PublicKey, ed25519.PrivateKey) {
			g.Configuration.FilesystemUUID = "87654321-4321-4321-4321-cba987654321"
			return f.public, f.key
		},
		"tampered secret": func(t *testing.T, f enrolledClaim, g *BootAuthorization) (ed25519.PublicKey, ed25519.PrivateKey) {
			g.Configuration.Files[3].SHA256 = strings.Repeat("9", 64)
			return f.public, f.key
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f, state, grant := activationFixture(t)
			public, key := mutate(t, f, &grant)
			raw, sig := signBootFixture(t, grant, key)
			installer := &installerFixture{}
			if _, err := state.activate(context.Background(), public, raw, sig, uint32(os.Geteuid()), uint32(os.Getegid()), priorBootID, installer.install); err == nil || installer.calls != 0 {
				t.Fatal("unbound grant installed")
			}
			for _, name := range []string{bootAuthorizationName, bootSignatureName} {
				if _, err := f.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("refused grant wrote", name)
				}
			}
		})
	}
}

// raw2Placeholder is a different but well-formed grant document.
func raw2Placeholder(raw []byte) []byte {
	return append(bytes.Clone(raw[:len(raw)-1]), ' ', raw[len(raw)-1])
}

// A grant whose boot guard and timers fail, are unverified or are not the
// units rendered for the grant is never reported as activated. The installed
// grant and every record written so far remain; nothing is retried.
func TestActivationRequiresVerifiedBootGuardAndTimers(t *testing.T) {
	for fault, records := range map[string][]string{
		"foreign units":     {},
		"rejected reply":    {"activation.automation.intent.json", "activation.automation.01.json"},
		"timers unverified": {"activation.automation.intent.json", "activation.automation.01.json"},
	} {
		t.Run(fault, func(t *testing.T) {
			f, state, grant := activationFixture(t)
			raw, sig := signBootFixture(t, grant, f.key)
			installer := &installerFixture{fault: fault}
			if _, err := state.activate(context.Background(), f.public, raw, sig, uint32(os.Geteuid()), uint32(os.Getegid()), priorBootID, installer.install); err == nil || installer.calls != 1 {
				t.Fatal("unverified automation accepted")
			}
			if installed, err := f.root.ReadFile(bootAuthorizationName); err != nil || !bytes.Equal(installed, raw) {
				t.Fatal("installed grant not preserved")
			}
			for _, name := range records {
				if _, err := f.root.Lstat(name); err != nil {
					t.Fatal("automation evidence lost", name)
				}
			}
			if _, err := f.root.Lstat("activation.automation.02.json"); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unverified automation recorded as complete")
			}
		})
	}
}

func TestActivationNativeGate(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("native gate exercised only for unprivileged test users")
	}
	if _, err := (&InitializedHost{}).Activate(context.Background(), nil, nil, nil); err == nil {
		t.Fatal("non-native activation accepted")
	}
}

func TestActivationRefusesExistingGraceWorkerBeforeInstallingTimers(t *testing.T) {
	for _, partial := range []bool{false, true} {
		f, state, grant := activationFixture(t)
		if f.root.Mkdir(graceWorkerDirectory, 0700) != nil {
			t.Fatal("directory")
		}
		if partial && f.root.Mkdir(graceWorkerDirectory+"/connections", 0700) != nil {
			t.Fatal("partial")
		}
		raw, sig := signBootFixture(t, grant, f.key)
		installer := &installerFixture{}
		_, err := state.activate(context.Background(), f.public, raw, sig, uint32(os.Geteuid()), uint32(os.Getegid()), priorBootID, installer.install)
		if err == nil || installer.calls != 0 {
			t.Fatal("existing worker state reached timer installation")
		}
		if _, err := f.root.Lstat(graceWorkerDirectory + "/dispatches"); !os.IsNotExist(err) {
			t.Fatal("partial state repaired")
		}
	}
}
