// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

const runtimeInstallStep = "runtime-install"

type runtimeInstallAuthority struct {
	mu       sync.Mutex
	claim    *Claim
	consumed bool
	targets  []hostruntime.InstallTarget
	receipts int
}

// InstallRuntime places compiled-catalog executables under the exclusive host
// claim. It executes no package scripts or daemons and grants no activation or
// cleanup authority. Runtime security acceptance remains a release prerequisite.
func (c *Claim) InstallRuntime(ctx context.Context, sourceDirectory string) (*hostruntime.Installation, error) {
	a, err := c.authorizeRuntimeInstall(ctx)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithDeadline(ctx, c.record.Request.ExpiresAt)
	defer cancel()
	installed, err := hostruntime.Install(ctx, sourceDirectory, a)
	if err != nil {
		return nil, err
	}
	good := false
	defer func() {
		if !good {
			installed.Close()
		}
	}()
	if installed.Revalidate(ctx) != nil {
		return nil, errEngineInstall
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.check(ctx, walltime.Now()) != nil || c.active != runtimeInstallStep || a.receipts != len(a.targets) || a.receipts == 0 {
		return nil, errEngineInstall
	}
	result := struct {
		Schema        string    `json:"schema"`
		ClaimSHA256   string    `json:"claimSHA256"`
		CatalogSHA256 string    `json:"catalogSHA256"`
		CompletedAt   time.Time `json:"completedAt"`
		Activated     bool      `json:"activated"`
	}{"HostRuntimeInstallResultV1", c.Digest(), installed.SHA256(), walltime.Now(), false}
	if writeStageRecord(c.root, "runtime.install.result.json", result) != nil {
		return nil, errEngineInstall
	}
	c.active = ""
	good = true
	return installed, nil
}
func (c *Claim) authorizeRuntimeInstall(ctx context.Context) (*runtimeInstallAuthority, error) {
	if c == nil {
		return nil, errEngineInstall
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.check(ctx, walltime.Now()) != nil || c.active != "" || c.runtimeInstallAttempted {
		return nil, errEngineInstall
	}
	c.runtimeInstallAttempted = true
	c.active = runtimeInstallStep
	return &runtimeInstallAuthority{claim: c}, nil
}
func (a *runtimeInstallAuthority) BeforeInstall(ctx context.Context, digest string, targets []hostruntime.InstallTarget) error {
	if a == nil || a.claim == nil {
		return errEngineInstall
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.consumed {
		return errEngineInstall
	}
	a.consumed = true
	c := a.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.check(ctx, walltime.Now()) != nil || c.active != runtimeInstallStep || digest != hostruntime.CatalogSHA256() || !hostruntime.ValidInstallTargets(targets) {
		return errEngineInstall
	}
	records := []string{"runtime.install.intent.json", "runtime.install.result.json"}
	for i := range targets {
		records = append(records, runtimeInstallReceiptName(i))
	}
	for _, name := range records {
		if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
			return errEngineInstall
		}
	}
	intent := struct {
		Schema        string                      `json:"schema"`
		ClaimSHA256   string                      `json:"claimSHA256"`
		CatalogSHA256 string                      `json:"catalogSHA256"`
		Targets       []hostruntime.InstallTarget `json:"targets"`
		CreatedAt     time.Time                   `json:"createdAt"`
	}{"HostRuntimeInstallIntentV1", c.Digest(), digest, targets, walltime.Now()}
	if writeStageRecord(c.root, "runtime.install.intent.json", intent) != nil {
		return errEngineInstall
	}
	a.targets = append([]hostruntime.InstallTarget(nil), targets...)
	return nil
}
func runtimeInstallReceiptName(index int) string {
	return "runtime.install." + strconv.Itoa(index) + ".json"
}
func (a *runtimeInstallAuthority) Revalidate(ctx context.Context) error {
	if a == nil || a.claim == nil {
		return errEngineInstall
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(a.targets) == 0 || c.active != runtimeInstallStep || c.check(ctx, walltime.Now()) != nil {
		return errEngineInstall
	}
	return nil
}
func (a *runtimeInstallAuthority) RecordInstalled(ctx context.Context, r hostruntime.InstallReceipt) error {
	if a == nil || a.claim == nil {
		return errEngineInstall
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	// Saving an already observed effect remains possible after approval expiry.
	if a.receipts >= len(a.targets) || r.Schema != "HostRuntimeInstalledV1" || r.CatalogSHA256 != hostruntime.CatalogSHA256() || r.Target != a.targets[a.receipts] || r.ObservedAt.IsZero() || r.ObservedAt.Location() != time.UTC || r.ObservedAt.Before(c.record.CreatedAt) || c.checkOwnership(ctx) != nil {
		return errEngineInstall
	}
	record := struct {
		Schema      string                     `json:"schema"`
		ClaimSHA256 string                     `json:"claimSHA256"`
		Receipt     hostruntime.InstallReceipt `json:"receipt"`
	}{"HostRuntimeInstallReceiptV1", c.Digest(), r}
	if writeStageRecord(c.root, runtimeInstallReceiptName(a.receipts), record) != nil {
		return errEngineInstall
	}
	a.receipts++
	return nil
}
