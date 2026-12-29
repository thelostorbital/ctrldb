// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
)

type RunnerInput struct {
	Schema           string          `json:"schema"`
	Request          Request         `json:"request"`
	Manifest         json.RawMessage `json:"manifest"`
	RuntimeDirectory string          `json:"runtimeDirectory"`
	// Mode selects the commands served after initialization: empty for a
	// deployment, RestoreRehearsalMode for an isolated restore target. It is
	// part of the enrolled, controller-bound input bytes.
	Mode string `json:"mode,omitempty"`
}

// RestoreRehearsalMode initializes a temporary isolated target that only
// configures its copied PBM storage and restores into itself; it never
// escrows, grants access, backs up or activates.
const RestoreRehearsalMode = "restore-rehearsal"

// ValidatedRunnerInput is immutable review data, not execution authority.
type ValidatedRunnerInput struct {
	input          RunnerInput
	data           []byte
	configuration  config.ProvisioningConfiguration
	engine         host.EngineFiles
	address        netip.Addr
	serverLifetime time.Duration
}

func ParseRunnerInput(raw []byte, now time.Time) (ValidatedRunnerInput, error) {
	fail := func() (ValidatedRunnerInput, error) { return ValidatedRunnerInput{}, errPreparation }
	if len(raw) == 0 || len(raw) > 2<<20 {
		return fail()
	}
	var input RunnerInput
	if json.Unmarshal(raw, &input) != nil {
		return fail()
	}
	canonical, err := json.Marshal(input)
	if err != nil || !bytes.Equal(raw, canonical) || input.Schema != "HostRunnerInputV1" || (input.Mode != "" && input.Mode != RestoreRehearsalMode) || input.Request.CASHA256 != "" || input.Request.ExpiresAt.Location() != time.UTC || !filepath.IsAbs(input.RuntimeDirectory) || filepath.Clean(input.RuntimeDirectory) != input.RuntimeDirectory {
		return fail()
	}
	check := input.Request
	check.CASHA256 = strings.Repeat("0", 64)
	if !validRequest(check, now) {
		return fail()
	}
	document, err := config.DecodeManifest(input.Manifest)
	if err != nil {
		return fail()
	}
	configuration, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil || configuration.Revision() != input.Request.ManifestSHA256 || configuration.Project() != input.Request.Project || configuration.Zone() != input.Request.Zone {
		return fail()
	}
	// Use the same candidate installation boundary as the reviewed plan. Stack
	// rendering alone does not check the OS publisher/family for pinned runtime
	// packages. This check precedes enrollment files, claims and host mutations;
	// it is not a substitute for original Compute image custody or live OS proof.
	if _, err := host.RenderProvisionedInstallation(configuration); err != nil {
		return fail()
	}
	var projection struct {
		Spec struct {
			Host struct {
				StackDir string `json:"stackDir"`
				DataDisk struct {
					Mount      string `json:"mount"`
					DeviceName string `json:"deviceName"`
				} `json:"dataDisk"`
			} `json:"host"`
			MongoDB struct {
				ReplicaSet string `json:"replicaSet"`
				TLS        struct {
					ServerCertDays int `json:"serverCertDays"`
				} `json:"tls"`
			} `json:"mongodb"`
		} `json:"spec"`
	}
	if json.Unmarshal(document.JSON(), &projection) != nil || projection.Spec.Host.DataDisk.DeviceName != input.Request.DataDevice || input.Request.BootDevice != configuration.Instance()+"-boot" || projection.Spec.MongoDB.ReplicaSet != input.Request.ReplicaSet {
		return fail()
	}
	layout, err := hostlayout.New(projection.Spec.Host.StackDir, projection.Spec.Host.DataDisk.Mount)
	if err != nil {
		return fail()
	}
	engine, err := host.RenderEngine(layout)
	if err != nil || engine.SHA256() != input.Request.EngineSHA256 {
		return fail()
	}
	address, err := netip.ParseAddr(configuration.PrivateAddress())
	if err != nil {
		return fail()
	}
	if input.Mode == RestoreRehearsalMode {
		// A target's own oplog slicer must never write chunks for the same
		// replica set into the copied backup prefix it restores from.
		storage, err := host.RenderProvisionedPBMStorage(configuration)
		var pitr struct {
			PITR struct {
				Enabled bool `json:"enabled"`
			} `json:"pitr"`
		}
		if err != nil || json.Unmarshal(storage.JSON(), &pitr) != nil || pitr.PITR.Enabled {
			return fail()
		}
	}
	return ValidatedRunnerInput{input, bytes.Clone(raw), configuration, engine, address, time.Duration(projection.Spec.MongoDB.TLS.ServerCertDays) * 24 * time.Hour}, nil
}
func (v ValidatedRunnerInput) StackDirectory() string { return v.engine.StackDirectory() }
func (v ValidatedRunnerInput) DataMount() string      { return v.engine.DataMount() }
func (v ValidatedRunnerInput) BundleSHA256() string   { return v.input.Request.BundleSHA256 }

// RestoreRehearsal reports whether this enrolled input is a restore target.
func (v ValidatedRunnerInput) RestoreRehearsal() bool { return v.input.Mode == RestoreRehearsalMode }
func (v ValidatedRunnerInput) Configuration() config.ProvisioningConfiguration {
	return v.configuration
}
func (v ValidatedRunnerInput) Prepare(ctx context.Context, now time.Time) (*PreparedInitialization, error) {
	if len(v.data) == 0 {
		return nil, errPreparation
	}
	return PrepareInitialization(ctx, v.input.Request, v.engine, v.address, v.input.RuntimeDirectory, now, 365*24*time.Hour, v.serverLifetime)
}

// sameBackupSchedule binds the signed timer schedule to the host's own
// validated manifest.
func sameBackupSchedule(b hostsystemd.BackupSchedule, c config.ProvisioningConfiguration) bool {
	at, jitter := c.BackupSchedule()
	return b.Time == at && b.JitterMinutes == jitter
}
