// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/pricing"
)

const (
	readCommandTimeout       = 120 * time.Second
	permissionCommandTimeout = 120 * time.Second
	readEvidenceTTL          = observation.MaxEvidenceLifetime
	maximumPriceTableBytes   = 8 << 20
)

type planFlags struct {
	initialPermissions                             bool
	manifest, account, gcloud, priceTable, planOut string
}

func (run *invocation) plan(args []string) int {
	set := newFlagSet("test-harness plan", run.stderr)
	var flags planFlags
	set.BoolVar(&flags.initialPermissions, "initial-permissions", false, "verify project permissions and explicitly defer resource checks until creation")
	set.StringVar(&flags.manifest, "manifest", "", "path to the disposable environment manifest")
	set.StringVar(&flags.account, "account", "", "explicit human account used for the read-only preflight")
	set.StringVar(&flags.gcloud, "gcloud", "", "absolute path to the gcloud executable")
	set.StringVar(&flags.priceTable, "price-table", "", "path to an externally verified V2 list-price table")
	set.StringVar(&flags.planOut, "plan-out", "", "path for the compiled plan (created exclusively, mode 0600)")
	if err := set.Parse(args); err != nil || set.NArg() != 0 {
		run.usage()
		return ExitUsage
	}
	if flags.manifest == "" || flags.account == "" || flags.planOut == "" {
		run.errorf("--manifest, --account, and --plan-out are required; no value is defaulted")
		return ExitUsage
	}
	code, err := run.compilePlan(run.environment.Context, flags)
	if err != nil {
		run.errorf("%v", err)
	}
	return code
}

// compilePlan runs manifest decode -> harness projection -> evidence gate ->
// sealed read-only observation -> compile -> exclusive write. Every failure
// returns before the next stage and never writes.
func (run *invocation) compilePlan(ctx context.Context, flags planFlags) (int, error) {
	document, err := readManifest(flags.manifest)
	if errors.Is(err, errManifestRead) {
		return ExitError, err
	}
	if err != nil {
		return ExitPreconditionFailed, fmt.Errorf("manifest rejected: %w", err)
	}
	configuration, err := config.HarnessConfigurationFromManifest(document)
	if err != nil {
		return ExitPreconditionFailed, fmt.Errorf("manifest is not a valid disposable test-isolation manifest: %w", err)
	}
	if _, err := os.Stat(flags.planOut); err == nil {
		return ExitPreconditionFailed, fmt.Errorf("plan output %q already exists; refusing to overwrite", filepath.Base(flags.planOut))
	} else if !errors.Is(err, os.ErrNotExist) {
		return ExitError, fmt.Errorf("inspect plan output: %w", err)
	}
	pricingProvider := run.providers.Pricing
	if pricingProvider == nil {
		if flags.priceTable == "" {
			return ExitPreconditionFailed, errors.New("--price-table is required; the embedded table is intentionally incomplete")
		}
		table, err := readPriceTable(flags.priceTable)
		if err != nil {
			return ExitPreconditionFailed, err
		}
		pricingProvider = explicitPricingProvider{table: table}
	}
	if run.providers.Permissions == nil && (flags.gcloud == "" || !filepath.IsAbs(flags.gcloud)) {
		return ExitPreconditionFailed, errors.New("--gcloud must be an absolute path for read-only permission proof; PATH lookup is not permitted")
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
	pricing, err := pricingProvider.Price(ctx, PricingRequest{
		Configuration: configuration, Preflight: preflight, Now: evidenceAt,
	})
	if err != nil {
		return ExitPreconditionFailed, fmt.Errorf("pricing evidence: %w", err)
	}
	permissionRequest := PermissionRequest{Account: flags.account, Project: configuration.Project(), Configuration: configuration,
		Preflight: preflight, Now: evidenceAt, InitialOnly: flags.initialPermissions}
	var permissions bootstrap.PermissionEvidence
	if run.providers.Permissions != nil {
		permissions, err = run.providers.Permissions.Prove(ctx, permissionRequest)
	} else {
		permissions, err = run.proveBootstrapPermissions(ctx, flags.gcloud, permissionRequest)
	}
	if err != nil {
		return ExitPreconditionFailed, fmt.Errorf("permission evidence: %w", err)
	}
	compileAt, err := run.sampleTime(evidenceAt)
	if err != nil {
		return ExitPreconditionFailed, err
	}
	if flags.initialPermissions {
		if err := bootstrap.ValidateInitialPermissionEvidence(configuration, flags.account, permissions, compileAt); err != nil {
			return ExitPreconditionFailed, err
		}
	} else if err := bootstrap.ValidateConfigurationPermissionEvidence(configuration, flags.account, permissions, compileAt); err != nil {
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

type explicitPricingProvider struct{ table pricing.Table }

func (provider explicitPricingProvider) Price(_ context.Context, request PricingRequest) (bootstrap.PricingEvidence, error) {
	return pricing.ProduceWithTable(provider.table, request.Configuration, request.Preflight, request.Now)
}

func readPriceTable(path string) (table pricing.Table, returnErr error) {
	file, err := os.Open(path)
	if err != nil {
		return pricing.Table{}, fmt.Errorf("read price table: %w", err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			closeErr := fmt.Errorf("close price table: %w", err)
			if returnErr == nil {
				returnErr = closeErr
			} else {
				returnErr = errors.Join(returnErr, closeErr)
			}
		}
	}()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return pricing.Table{}, errors.New("price table must be a regular file")
	}
	encoded, err := io.ReadAll(io.LimitReader(file, maximumPriceTableBytes+1))
	if err != nil {
		return pricing.Table{}, fmt.Errorf("read price table: %w", err)
	}
	if len(encoded) > maximumPriceTableBytes {
		return pricing.Table{}, errors.New("price table exceeds the 8 MiB limit")
	}
	table, err = pricing.ParseTable(encoded)
	if err != nil {
		return pricing.Table{}, fmt.Errorf("price table rejected: %w", err)
	}
	return table, nil
}

func (run *invocation) proveBootstrapPermissions(ctx context.Context, gcloudPath string, request PermissionRequest) (bootstrap.PermissionEvidence, error) {
	if request.Project != request.Configuration.Project() || request.Now.IsZero() {
		return bootstrap.PermissionEvidence{}, errors.New("permission request does not match the configured project and trusted clock")
	}
	home, err := run.environment.HomeDir()
	if err != nil || home == "" {
		return bootstrap.PermissionEvidence{}, errors.New("home directory is not available")
	}
	sdkConfig := run.environment.Getenv("CLOUDSDK_CONFIG")
	if sdkConfig == "" {
		sdkConfig = filepath.Join(home, ".config", "gcloud")
	}
	scratch, err := os.MkdirTemp("", "ctrldb-plan-permissions-")
	if err != nil {
		return bootstrap.PermissionEvidence{}, fmt.Errorf("create permission scratch directory: %w", err)
	}
	client, clientErr := gcp.NewIAMClient(gcp.IAMClientOptions{
		GoogleCredentialsFile: filepath.Join(sdkConfig, "application_default_credentials.json"),
		GcloudPath:            gcloudPath, SearchPath: gcloudSearchPath(gcloudPath), Home: home, CloudSDKConfig: sdkConfig,
		// Permission Troubleshooter can spend most of 30 seconds evaluating PAB.
		// Include SDK/auth overhead without extending the outer evidence deadline.
		Locale: "C.UTF-8", CommandTimeout: permissionCommandTimeout, ScratchDirectory: scratch,
		Clock: func() time.Time { return run.environment.Now().UTC().Truncate(time.Second) },
	})
	if clientErr != nil {
		_ = os.Remove(scratch)
		return bootstrap.PermissionEvidence{}, fmt.Errorf("permission client: %w", clientErr)
	}
	proofRequest := gcp.BootstrapPermissionProofRequest{Account: request.Account, Configuration: request.Configuration, Preflight: request.Preflight}
	var evidence bootstrap.PermissionEvidence
	var proofErr error
	if request.InitialOnly {
		evidence, proofErr = client.ProveBootstrapInitialPermissions(ctx, proofRequest)
	} else {
		evidence, proofErr = client.ProveBootstrapPermissions(ctx, proofRequest)
	}
	cleanupErr := os.Remove(scratch)
	if proofErr != nil {
		return bootstrap.PermissionEvidence{}, proofErr
	}
	if cleanupErr != nil {
		return bootstrap.PermissionEvidence{}, fmt.Errorf("remove permission scratch directory: %w", cleanupErr)
	}
	return evidence, nil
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
	return run.readClient(gcloudPath)
}

func (run *invocation) readClient(gcloudPath string) (*gcp.ReadClient, error) {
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
		GoogleCredentialsFile: filepath.Join(sdkConfig, "application_default_credentials.json"),
		GcloudPath:            gcloudPath, SearchPath: gcloudSearchPath(gcloudPath), Home: home, CloudSDKConfig: sdkConfig,
		Locale: "C.UTF-8", CommandTimeout: readCommandTimeout, EvidenceTTL: readEvidenceTTL, PricingEvidenceTTL: observation.MaxPricingEvidenceLifetime,
		Clock: func() time.Time { return run.environment.Now().UTC() },
		// Persistent SDK read workers stay opt-in until a live apply has run
		// with them end to end (one live apply stopped in control storage
		// with workers on, cause not yet isolated).
		SDKWorkers: run.environment.Getenv("CTRLDB_SDK_WORKERS") == "1",
	})
	if err != nil {
		return nil, fmt.Errorf("read client: %w", err)
	}
	// An operator-requested forensic record of every provider call; it never
	// changes a call's outcome.
	if path := run.environment.Getenv("CTRLDB_PROVIDER_TRACE"); path != "" {
		if err := gcp.EnableProviderTrace(path); err != nil {
			return nil, fmt.Errorf("provider trace: %w", err)
		}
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

// gcloud's launcher uses system utilities and a system Python when its SDK
// archive has no bundled interpreter. Never inherit a workstation PATH with
// relative or caller-controlled helper directories.
func gcloudSearchPath(executable string) string {
	return filepath.Dir(executable) + string(os.PathListSeparator) + "/usr/bin" + string(os.PathListSeparator) + "/bin"
}
