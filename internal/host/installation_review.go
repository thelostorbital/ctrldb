// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package host

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
)

// InstallationReview binds public candidate configuration, not installed state,
// release-key trust, runtime security acceptance, or permission to execute.
// Content strings preserve the exact bytes used by the existing renderers.
type InstallationReview struct {
	document []byte
	digest   string
}

func (r InstallationReview) JSON() []byte   { return append([]byte(nil), r.document...) }
func (r InstallationReview) SHA256() string { return r.digest }

type installationFileReview struct {
	Role    string `json:"role"`
	Content string `json:"content"`
	SHA256  string `json:"sha256"`
}
type installationReviewWire struct {
	Schema                 string                   `json:"schema"`
	Platform               string                   `json:"platform"`
	ManifestSHA256         string                   `json:"manifestSha256"`
	StackDirectory         string                   `json:"stackDirectory"`
	DataMount              string                   `json:"dataMount"`
	EngineSHA256           string                   `json:"engineSha256"`
	RuntimeCatalogSHA256   string                   `json:"runtimeCatalogSha256"`
	MongoImage             string                   `json:"mongoImage"`
	MongoImageConfigDigest string                   `json:"mongoImageConfigDigest"`
	PBMImage               string                   `json:"pbmImage"`
	PBMImageConfigDigest   string                   `json:"pbmImageConfigDigest"`
	Files                  []installationFileReview `json:"files"`
}

// RenderProvisionedInstallation reuses the executable stack and engine renderers
// so approval covers the same inputs as installation. File roles are a closed
// review vocabulary, not caller-supplied destination paths or upload authority.
func RenderProvisionedInstallation(c config.ProvisioningConfiguration) (InstallationReview, error) {
	stack, err := RenderProvisionedStack(c)
	if err != nil {
		return InstallationReview{}, err
	}
	var manifest struct {
		Spec struct {
			Host struct {
				StackDir string `json:"stackDir"`
				BootDisk struct {
					ImageProject string `json:"imageProject"`
					ImageFamily  string `json:"imageFamily"`
				} `json:"bootDisk"`
				DataDisk struct {
					Mount string `json:"mount"`
				} `json:"dataDisk"`
			} `json:"host"`
		} `json:"spec"`
	}
	if json.Unmarshal(c.Manifest().JSON(), &manifest) != nil {
		return InstallationReview{}, errors.New("invalid host installation inputs")
	}
	if manifest.Spec.Host.BootDisk.ImageProject != "ubuntu-os-cloud" || manifest.Spec.Host.BootDisk.ImageFamily != "ubuntu-2204-lts" {
		return InstallationReview{}, errors.New("host image selectors do not match the candidate runtime OS")
	}
	layout, err := hostlayout.New(manifest.Spec.Host.StackDir, manifest.Spec.Host.DataDisk.Mount)
	if err != nil {
		return InstallationReview{}, err
	}
	engine, err := RenderEngine(layout)
	if err != nil {
		return InstallationReview{}, err
	}
	wire := installationReviewWire{Schema: "HostInstallationReviewV1", Platform: "ubuntu-22.04/amd64", ManifestSHA256: c.Revision(), StackDirectory: layout.StackDirectory(), DataMount: layout.DataMount(), EngineSHA256: engine.SHA256(), RuntimeCatalogSHA256: engine.RuntimeSHA256(), MongoImage: MongoImage, MongoImageConfigDigest: MongoImageConfigDigest, PBMImage: PBMImage, PBMImageConfigDigest: PBMImageConfigDigest}
	for _, file := range []struct {
		role string
		data []byte
	}{
		{"runtime-catalog", hostruntime.CatalogJSON()},
		{"container-layout", stack.ComposeJSON()},
		{"mongod-configuration", stack.MongodJSON()},
		{"engine-configuration", engine.DaemonJSON()},
		{"engine-service", engine.ServiceUnit()},
		{"containerd-configuration", engine.ContainerdTOML()},
		{"containerd-service", engine.ContainerdUnit()},
	} {
		digest := sha256.Sum256(file.data)
		wire.Files = append(wire.Files, installationFileReview{file.role, string(file.data), hex.EncodeToString(digest[:])})
	}
	data, err := json.Marshal(wire)
	if err != nil {
		return InstallationReview{}, errors.New("host installation review encoding")
	}
	digest := sha256.Sum256(data)
	return InstallationReview{data, hex.EncodeToString(digest[:])}, nil
}
