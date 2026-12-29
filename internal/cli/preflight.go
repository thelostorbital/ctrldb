// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/redact"
)

const maximumManifestBytes = 1 << 20

var errManifestRead = errors.New("cannot read manifest")

func readManifest(path string) (document config.ManifestDocument, resultErr error) {
	file, err := os.Open(path)
	if err != nil {
		return config.ManifestDocument{}, errManifestRead
	}
	defer func() {
		if err := file.Close(); err != nil {
			document = config.ManifestDocument{}
			resultErr = errors.Join(resultErr, errManifestRead)
		}
	}()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return config.ManifestDocument{}, errors.New("manifest must be a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, maximumManifestBytes+1))
	if err != nil || len(data) > maximumManifestBytes {
		return config.ManifestDocument{}, errors.New("manifest unreadable or exceeds 1 MiB limit")
	}
	return config.DecodeManifest(data)
}

func (run *invocation) validateManifest(args []string) int {
	set := newFlagSet("validate", run.stderr)
	path := set.String("manifest", "", "manifest to validate locally")
	asJSON := set.Bool("json", false, "emit local validation JSON")
	provisioning := set.Bool("provisioning", false, "also validate new single-node deployment inputs")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *path == "" {
		return ExitUsage
	}
	document, err := readManifest(*path)
	if err != nil {
		run.errorf("manifest rejected: %v", err)
		return ExitPreconditionFailed
	}
	if *provisioning {
		target, err := config.ProvisioningConfigurationFromManifest(document)
		if err != nil {
			run.errorf("provisioning inputs rejected: %v", err)
			return ExitPreconditionFailed
		}
		if *asJSON {
			return run.writeJSON(struct {
				Schema           string `json:"schema"`
				Valid            bool   `json:"valid"`
				ManifestSHA256   string `json:"manifestSha256"`
				Project          string `json:"project"`
				Instance         string `json:"instance"`
				ProviderVerified bool   `json:"providerVerified"`
			}{"ProvisioningValidationV1", true, target.Revision(), target.Project(), target.Instance(), false})
		}
		run.outputf("manifest %s passes local single-node provisioning checks; provider readiness and software compatibility have not been checked", target.Environment())
		return ExitOK
	}
	if *asJSON {
		return run.writeJSON(struct {
			Schema string `json:"schema"`
			Valid  bool   `json:"valid"`
			Name   string `json:"name"`
		}{"ManifestValidationV1", true, document.Identity().Metadata.Name})
	}
	run.outputf("manifest %s passes local schema and policy validation; provider readiness has not been checked", document.Identity().Metadata.Name)
	return ExitOK
}

// preflight exposes the sealed read-only provider path independently of plan
// pricing. It never constructs an approval, lock, or mutation adapter.
func (run *invocation) preflight(args []string) int {
	set := newFlagSet("test-harness preflight", run.stderr)
	path := set.String("manifest", "", "disposable environment manifest")
	account := set.String("account", "", "explicit authenticated account")
	executable := set.String("gcloud", "", "absolute gcloud executable path")
	asJSON := set.Bool("json", false, "emit HarnessPreflightV1 JSON")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *path == "" || *account == "" {
		return ExitUsage
	}
	document, err := readManifest(*path)
	if err != nil {
		run.errorf("manifest rejected: %v", err)
		return ExitPreconditionFailed
	}
	configuration, err := config.HarnessConfigurationFromManifest(document)
	if err != nil {
		run.errorf("disposable harness configuration required: %v", err)
		return ExitPreconditionFailed
	}
	reader, err := run.observer(*executable)
	if err != nil {
		run.errorf("%v", err)
		return ExitPreconditionFailed
	}
	ctx, cancel := context.WithTimeout(run.environment.Context, observation.MaxEvidenceLifetime)
	defer cancel()
	observed, err := reader.ObserveHarness(ctx, gcp.HarnessReadRequest{
		Account: *account, Configuration: configuration, RequiredAPIs: bootstrap.RequiredAPIs(),
	})
	if err != nil {
		run.errorf("read-only preflight failed: %v", err)
		return ExitPreconditionFailed
	}
	now, err := run.sampleTime(observed.ObservedAt())
	if err != nil || ctx.Err() != nil || !observed.FreshAt(now) || observed.Account() != *account ||
		observed.Project() != configuration.Project() || observed.Region() != configuration.Region() || observed.Zone() != configuration.Zone() {
		run.errorf("preflight evidence is stale or does not match the requested identity")
		return ExitPreconditionFailed
	}
	if *asJSON {
		return run.writeJSON(struct {
			Schema     string                   `json:"schema"`
			Project    string                   `json:"project"`
			Region     string                   `json:"region"`
			Zone       string                   `json:"zone"`
			ObservedAt time.Time                `json:"observedAt"`
			ValidUntil time.Time                `json:"validUntil"`
			Revision   string                   `json:"revision"`
			Resources  []observation.Resource   `json:"resources"`
			APIs       []observation.APIService `json:"apis"`
		}{"HarnessPreflightV1", observed.Project(), observed.Region(), observed.Zone(), observed.ObservedAt(), observed.ValidUntil(), observed.Revision(), observed.Resources(), observed.APIs()})
	}
	run.outputf("observed %d resources in %s; evidence valid until %s; this inventory does not authorize apply", len(observed.Resources()), observed.Project(), observed.ValidUntil().Format(time.RFC3339))
	return ExitOK
}

func (run *invocation) writeJSON(value any) int {
	encoded, err := json.Marshal(value)
	if err != nil {
		return ExitError
	}
	// Text redaction can remove JSON delimiters or replace a scalar with an
	// unquoted marker. Traverse values before serialization instead. This is a
	// sanitized display, not a replacement for the original hashed artifact.
	output := redact.SanitizeJSON(encoded).String() + "\n"
	written, err := io.WriteString(run.stdout, output)
	if err != nil || written != len(output) {
		return ExitError
	}
	return ExitOK
}
