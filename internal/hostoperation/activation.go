// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

var errActivation = errors.New("normal-operation activation refused or incomplete; preserve claim and records and investigate")

const (
	bootAuthorizationName = "host.boot.authorization.json"
	bootSignatureName     = "host.boot.authorization.sig"
)

// ActivationReady proposes only public digests of the fixed boot files. The
// controller derives every other boot field from original creation evidence.
type ActivationReady struct {
	Schema      string           `json:"schema"`
	ClaimSHA256 string           `json:"claimSHA256"`
	Files       []BootFileDigest `json:"files"`
}

// ActivationResult reports a durable, self-verified boot grant for the claim
// and the verified boot guard and health/backup/grace timers. It is not quiescence
// proof or permission to release cloud ownership.
type ActivationResult struct {
	Schema              string                        `json:"schema"`
	ClaimSHA256         string                        `json:"claimSHA256"`
	AuthorizationSHA256 string                        `json:"authorizationSHA256"`
	Automation          hostsystemd.AutomationReceipt `json:"automation"`
	RecordedAt          time.Time                     `json:"recordedAt"`
}

// automationInstaller installs the boot guard and timers beside the original
// running engine, which stays disabled. It never starts a service directly,
// restarts, stops or disables a unit.
type automationInstaller func(context.Context, hostsystemd.AutomationAuthority, hostsystemd.AutomationUnits) (hostsystemd.AutomationReceipt, error)

func expectedAutomation(a hostsystemd.AutomationReceipt, units hostsystemd.AutomationUnits) bool {
	return a.Schema == "HostAutomationUnitsV1" && a.UnitsSHA256 == units.SHA256() && a.Manager != "" && slices.Equal(a.Written, units.Names()) && a.ReplyAccepted && slices.Equal(a.Started, units.Timers()) && a.Verified && a.ObservedAt.Location() == time.UTC
}

// grantAutomation renders the only units a grant may install.
func grantAutomation(c BootConfiguration, pin string) (hostsystemd.AutomationUnits, error) {
	return hostsystemd.RenderAutomation(c.StackDirectory, c.DataMount, c.BundleSHA256, pin, c.BackupSchedule)
}

// VerifyActivationResult checks a reported activation against the exact grant
// document the controller sent and the enrolled controller key pin: the
// self-verified grant and the verified boot guard and timers rendered for it.
func VerifyActivationResult(r ActivationResult, claim string, document []byte, pin string, now time.Time) bool {
	var grant BootAuthorization
	if json.Unmarshal(document, &grant) != nil {
		return false
	}
	units, err := grantAutomation(grant.Configuration, pin)
	sum := sha256.Sum256(document)
	return err == nil && r.Schema == "HostActivationResultV1" && r.ClaimSHA256 == claim && grant.ClaimSHA256 == claim && r.AuthorizationSHA256 == hex.EncodeToString(sum[:]) &&
		r.RecordedAt.Location() == time.UTC && !r.RecordedAt.After(now.Add(5*time.Second)) &&
		expectedAutomation(r.Automation, units) && !r.Automation.ObservedAt.After(r.RecordedAt)
}

// activationReady hashes the fixed boot files under the original claim root.
// Secret bytes are cleared after hashing and never leave this process.
func (s *InitializedHost) activationReady() (ActivationReady, error) {
	if s == nil || s.claim == nil || s.claim.root == nil {
		return ActivationReady{}, errActivation
	}
	ready := ActivationReady{Schema: "HostActivationReadyV1", ClaimSHA256: s.claim.Digest()}
	for _, path := range bootFilePaths() {
		file, err := s.claim.root.Open(path)
		if err != nil {
			return ActivationReady{}, errActivation
		}
		raw, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
		closeErr := file.Close()
		if err != nil || closeErr != nil || len(raw) == 0 || len(raw) > 1<<20 {
			clear(raw)
			return ActivationReady{}, errActivation
		}
		sum := sha256.Sum256(raw)
		clear(raw)
		ready.Files = append(ready.Files, BootFileDigest{Path: path, SHA256: hex.EncodeToString(sum[:])})
	}
	return ready, nil
}

// Activate installs one controller-signed grant for exactly this original claim.
// Installation is create-only: an existing grant is never replaced, and any
// partial write remains for investigation. Success requires the boot loader to
// accept the installed files from disk with the enrolled key pin.
func (s *InitializedHost) Activate(ctx context.Context, key, document, signature []byte) (ActivationResult, error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 || s == nil || s.claim == nil {
		return ActivationResult{}, errActivation
	}
	// The native root is the signed stack itself; the shared path below also
	// requires the boot loader to bind that stack to the enrolled input.
	proof, err := VerifyBootAuthorization(key, document, signature, walltime.Now())
	if err != nil || s.claim.root == nil || s.claim.root.Name() != proof.grant.Configuration.StackDirectory {
		return ActivationResult{}, errActivation
	}
	s.mu.Lock()
	engine := s.engine
	s.mu.Unlock()
	if engine == nil || engine.running == nil {
		return ActivationResult{}, errActivation
	}
	install := func(ctx context.Context, a hostsystemd.AutomationAuthority, units hostsystemd.AutomationUnits) (hostsystemd.AutomationReceipt, error) {
		return engine.running.InstallAutomation(ctx, units, a)
	}
	bootID, err := currentBootID()
	if err != nil {
		return ActivationResult{}, errActivation
	}
	return s.activate(ctx, key, document, signature, 10001, 10001, bootID, install)
}

func (s *InitializedHost) activate(ctx context.Context, key, document, signature []byte, containerUID, containerGID uint32, bootID string, install automationInstaller) (ActivationResult, error) {
	fail := func() (ActivationResult, error) { return ActivationResult{}, errActivation }
	if s == nil || s.claim == nil || ctx == nil || ctx.Err() != nil || install == nil || !bootIDPattern.MatchString(bootID) {
		return fail()
	}
	c := s.claim
	now := walltime.Now()
	proof, err := VerifyBootAuthorization(key, document, signature, now)
	if err != nil || !proof.InstallableAt(now) {
		return fail()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.check(ctx, now) != nil || c.controller == nil || c.controller.lost || !bytes.Equal(c.controller.key, key) {
		return fail()
	}
	g, r := proof.grant, c.record.Request
	cfg := g.Configuration
	inputBytes, inputErr := readEnrollmentFile(c.root, "operation-input.json", 2<<20)
	enrolled, parseErr := ParseRunnerInput(inputBytes, now)
	if inputErr != nil || parseErr != nil || enrolled.input.Request.ManifestSHA256 != cfg.ManifestSHA256 || enrolled.configuration.Project() != cfg.Control.Project || enrolled.configuration.Environment() != cfg.Control.Environment {
		return fail()
	}
	if g.ClaimSHA256 != c.Digest() || g.OperationID != r.OperationID || cfg.ManifestSHA256 != r.ManifestSHA256 || cfg.BundleSHA256 != r.BundleSHA256 || cfg.EngineSHA256 != r.EngineSHA256 || cfg.FilesystemUUID != r.FilesystemUUID || cfg.ReplicaSet != r.ReplicaSet || cfg.MemberDNS != r.MemberDNS || cfg.Files[5].SHA256 != r.CASHA256 || cfg.Resources.Project != r.Project || cfg.Resources.Zone != r.Zone || cfg.Resources.InstanceID != r.InstanceID || cfg.Resources.BootDisk.DeviceName != r.BootDevice || cfg.Resources.DataDisk.DeviceName != r.DataDevice {
		return fail()
	}
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if verifyVisibleBootRoot(c.root) != nil || checkBootConfigurationFiles(checkCtx, c.root, cfg, containerUID, containerGID) != nil {
		return fail()
	}
	for _, name := range []string{bootAuthorizationName, bootSignatureName} {
		if _, err := c.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return fail()
		}
	}
	if !proof.InstallableAt(walltime.Now()) || ctx.Err() != nil {
		return fail()
	}
	if writeEnrollmentFile(c.root, bootAuthorizationName, document) != nil || writeEnrollmentFile(c.root, bootSignatureName, signature) != nil {
		return fail()
	}
	pin := keyPin(key)
	loaded, _, err := loadEnrolledBoot(c.root, pin, walltime.Now())
	if err != nil || loaded.SHA256() != proof.SHA256() {
		return fail()
	}
	units, err := grantAutomation(cfg, pin)
	if err != nil || prepareAutomationDirectory(c.root) != nil || prepareGraceWorkerDirectories(c.root) != nil {
		return fail()
	}
	// The boot guard and timers are the final mutations of the session; the
	// engine stays disabled and starts at boot only after the guard verifies.
	authority := &activationAutomationAuthority{claim: c, pin: pin, proof: proof, units: units}
	automation, err := install(ctx, authority, units)
	if err != nil || !authority.verified || !expectedAutomation(automation, units) {
		return fail()
	}
	initialBoot := activationBootRecord{"HostActivationBootV1", c.Digest(), proof.SHA256(), bootID, walltime.Now()}
	if writeStageRecord(c.root, activationBootName, initialBoot) != nil {
		return fail()
	}
	return ActivationResult{Schema: "HostActivationResultV1", ClaimSHA256: c.Digest(), AuthorizationSHA256: proof.SHA256(), Automation: automation, RecordedAt: walltime.Now()}, nil
}

// activationAutomationAuthority binds the single automation installation to
// the installed grant and the still-current original claim. The caller holds
// the claim lock; callbacks never touch the systemd connection.
type activationAutomationAuthority struct {
	claim            *Claim
	pin              string
	proof            *SignedBootAuthorization
	units            hostsystemd.AutomationUnits
	intent, verified bool
	records          int
}

type activationAutomationRecord struct {
	Schema              string                        `json:"schema"`
	ClaimSHA256         string                        `json:"claimSHA256"`
	AuthorizationSHA256 string                        `json:"authorizationSHA256"`
	Receipt             hostsystemd.AutomationReceipt `json:"receipt"`
}

func (a *activationAutomationAuthority) Revalidate(ctx context.Context) error {
	now := walltime.Now()
	if ctx == nil || ctx.Err() != nil || a.claim.check(ctx, now) != nil {
		return errActivation
	}
	loaded, _, err := loadEnrolledBoot(a.claim.root, a.pin, now)
	if err != nil || loaded.SHA256() != a.proof.SHA256() {
		return errActivation
	}
	return nil
}

func (a *activationAutomationAuthority) BeforeAutomation(ctx context.Context, r hostsystemd.AutomationReceipt) error {
	if a.intent || r.Schema != "HostAutomationUnitsV1" || r.UnitsSHA256 != a.units.SHA256() || len(r.Written) != 0 || r.Verified || a.Revalidate(ctx) != nil {
		return errActivation
	}
	a.intent = true
	return writeStageRecord(a.claim.root, "activation.automation.intent.json", activationAutomationRecord{"HostActivationAutomationV1", a.claim.Digest(), a.proof.SHA256(), r})
}

// RecordAutomation preserves every reported partial or final state in order.
func (a *activationAutomationAuthority) RecordAutomation(_ context.Context, r hostsystemd.AutomationReceipt) error {
	if !a.intent || a.verified || a.records >= 16 || r.UnitsSHA256 != a.units.SHA256() {
		return errActivation
	}
	a.records++
	if err := writeStageRecord(a.claim.root, fmt.Sprintf("activation.automation.%02d.json", a.records), activationAutomationRecord{"HostActivationAutomationV1", a.claim.Digest(), a.proof.SHA256(), r}); err != nil {
		return err
	}
	a.verified = r.Verified
	return nil
}

// keyPin is the enrolled controller key digest the automation units carry.
func keyPin(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:])
}
