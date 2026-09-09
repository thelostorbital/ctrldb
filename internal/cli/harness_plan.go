// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

const (
	readCommandTimeout = 30 * time.Second
	readEvidenceTTL    = observation.MaxEvidenceLifetime
	// ErrEvidenceProvidersUnwired names the M1-09b gap: pricing and permission
	// evidence providers are not part of this build, so no plan can be compiled.
	evidenceUnwiredMessage = "pricing and permission evidence providers are not wired in this build (pending M1-09b); no plan was compiled and nothing was written"
)

// ErrEvidenceProvidersUnwired is returned by plan when no evidence provider
// exists. It is a precondition failure, never a fallback to defaults.
var ErrEvidenceProvidersUnwired = errors.New(evidenceUnwiredMessage)

type planFlags struct {
	manifest, account, gcloud, planOut string
}

func (run *invocation) plan(args []string) int {
	set := newFlagSet("test-harness plan", run.stderr)
	var flags planFlags
	set.StringVar(&flags.manifest, "manifest", "", "path to the disposable environment manifest")
	set.StringVar(&flags.account, "account", "", "explicit human account used for the read-only preflight")
	set.StringVar(&flags.gcloud, "gcloud", "", "absolute path to the gcloud executable")
	set.StringVar(&flags.planOut, "plan-out", "", "path for the compiled plan (created exclusively, mode 0600)")
	if err := set.Parse(args); err != nil || set.NArg() != 0 {
		run.usage()
		return ExitUsage
	}
	if flags.manifest == "" || flags.account == "" || flags.planOut == "" {
		run.errorf("--manifest, --account, and --plan-out are required; no value is defaulted")
		return ExitUsage
	}
	code, err := run.compilePlan(context.Background(), flags)
	if err != nil {
		run.errorf("%v", err)
	}
	return code
}

// compilePlan runs manifest decode -> harness projection -> evidence gate ->
// sealed read-only observation -> compile -> exclusive write. Every failure
// returns before the next stage and never writes.
func (run *invocation) compilePlan(ctx context.Context, flags planFlags) (int, error) {
	manifest, err := os.ReadFile(flags.manifest)
	if err != nil {
		return ExitError, fmt.Errorf("read manifest: %w", err)
	}
	document, err := config.DecodeManifest(manifest)
	if err != nil {
		return ExitPreconditionFailed, fmt.Errorf("manifest rejected: %w", err)
	}
	configuration, err := config.HarnessConfigurationFromManifest(document)
	if err != nil {
		return ExitPreconditionFailed, fmt.Errorf("manifest is not a valid disposable test-isolation manifest: %w", err)
	}
	if run.providers.Pricing == nil || run.providers.Permissions == nil {
		return ExitPreconditionFailed, ErrEvidenceProvidersUnwired
	}
	if _, err := os.Stat(flags.planOut); err == nil {
		return ExitPreconditionFailed, fmt.Errorf("plan output %q already exists; refusing to overwrite", filepath.Base(flags.planOut))
	}
	observer, err := run.observer(flags.gcloud)
	if err != nil {
		return ExitPreconditionFailed, err
	}
	preflight, err := observer.ObserveHarness(ctx, gcp.HarnessReadRequest{
		Account: flags.account, Configuration: configuration, RequiredAPIs: bootstrap.RequiredAPIs(),
	})
	if err != nil {
		return ExitError, fmt.Errorf("read-only preflight failed before a plan was created; retry from the start: %w", err)
	}
	evidenceAt, err := run.sampleTime(time.Time{})
	if err != nil {
		return ExitPreconditionFailed, err
	}
	pricing, err := run.providers.Pricing.Price(ctx, PricingRequest{
		Configuration: configuration, Preflight: preflight, Now: evidenceAt,
	})
	if err != nil {
		return ExitPreconditionFailed, fmt.Errorf("pricing evidence: %w", err)
	}
	permissions, err := run.providers.Permissions.Prove(ctx, PermissionRequest{
		Account: flags.account, Project: configuration.Project(), Configuration: configuration,
		Preflight: preflight, Now: evidenceAt,
	})
	if err != nil {
		return ExitPreconditionFailed, fmt.Errorf("permission evidence: %w", err)
	}
	compileAt, err := run.sampleTime(evidenceAt)
	if err != nil {
		return ExitPreconditionFailed, err
	}
	planID, err := newPlanID()
	if err != nil {
		return ExitError, err
	}
	// The first WF-TEST-01 bootstrap seeds the approved policy object from
	// this same manifest (D-158, K4), so the local snapshot hash is the
	// approved hash by construction; a later run reads it from the store.
	snapshot, err := config.BuildPolicySnapshot(document)
	if err != nil {
		return ExitPreconditionFailed, fmt.Errorf("policy snapshot: %w", err)
	}
	compiled, err := bootstrap.Compile(bootstrap.CompileRequest{
		Configuration: configuration, Preflight: preflight, PlanID: planID,
		CreatedAt: compileAt, ExpiresAt: compileAt.Add(configuration.PlanValidity()),
		LocalPolicyHash: snapshot.SHA256(), ApprovedPolicyHash: snapshot.SHA256(),
		Pricing: pricing, Permissions: permissions,
	})
	if err != nil {
		if errors.Is(err, bootstrap.ErrPlanBlocked) {
			return ExitPreconditionFailed, fmt.Errorf("plan blocked: %w", err)
		}
		return ExitError, fmt.Errorf("compile: %w", err)
	}
	writeAt, err := run.sampleTime(compileAt)
	if err != nil {
		return ExitPreconditionFailed, err
	}
	if !preflight.FreshAt(writeAt) || !freshWindow(pricing.ObservedAt, pricing.ValidUntil, writeAt) ||
		!freshWindow(permissions.ObservedAt, permissions.ValidUntil, writeAt) ||
		!writeAt.Before(compiled.Plan().ExpiresAt) {
		return ExitStalePlan, errors.New("evidence or compiled plan expired before the plan could be written")
	}
	encoded, err := compiled.CanonicalJSON()
	if err != nil {
		return ExitError, fmt.Errorf("encode plan: %w", err)
	}
	if err := writeExclusive(flags.planOut, encoded); err != nil {
		return ExitError, err
	}
	run.outputf("plan %s written (document sha256 %s); review with `ctrldb test-harness show-plan %s`",
		compiled.Plan().PlanID, compiled.DocumentHash(), filepath.Base(flags.planOut))
	return ExitOK, nil
}

func (run *invocation) sampleTime(notBefore time.Time) (time.Time, error) {
	now := run.environment.Now()
	if now.IsZero() {
		return time.Time{}, errors.New("trusted clock returned zero time")
	}
	now = now.UTC().Truncate(time.Second)
	if !notBefore.IsZero() && now.Before(notBefore) {
		return time.Time{}, errors.New("trusted clock moved backward")
	}
	return now, nil
}

func freshWindow(observedAt, validUntil, at time.Time) bool {
	return !at.Before(observedAt) && at.Before(validUntil)
}

// observer returns the injected observer or constructs the sealed read-only
// client. It is reached only after the evidence gate passed.
func (run *invocation) observer(gcloudPath string) (HarnessObserver, error) {
	if run.providers.Observer != nil {
		return run.providers.Observer, nil
	}
	if gcloudPath == "" || !filepath.IsAbs(gcloudPath) {
		return nil, errors.New("--gcloud must be an absolute path; PATH lookup is not permitted")
	}
	home, err := run.environment.HomeDir()
	if err != nil || home == "" {
		return nil, errors.New("home directory is not available")
	}
	sdkConfig := run.environment.Getenv("CLOUDSDK_CONFIG")
	if sdkConfig == "" {
		sdkConfig = filepath.Join(home, ".config", "gcloud")
	}
	client, err := gcp.NewReadClient(gcp.ReadClientOptions{
		GcloudPath: gcloudPath, SearchPath: filepath.Dir(gcloudPath), Home: home, CloudSDKConfig: sdkConfig,
		Locale: "C.UTF-8", CommandTimeout: readCommandTimeout, EvidenceTTL: readEvidenceTTL,
		Clock: func() time.Time { return run.environment.Now().UTC() },
	})
	if err != nil {
		return nil, fmt.Errorf("read client: %w", err)
	}
	return client, nil
}

func newPlanID() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("plan id: %w", err)
	}
	return "plan-" + hex.EncodeToString(raw[:]), nil
}

// writeExclusive creates the file with O_EXCL and mode 0600 and syncs it.
func writeExclusive(path string, content []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create plan output: %w", err)
	}
	if _, err := file.Write(content); err != nil {
		_ = file.Close()
		return fmt.Errorf("write plan output: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync plan output: %w", err)
	}
	return file.Close()
}
