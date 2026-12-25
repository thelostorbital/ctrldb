// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

// HostExecutorReview pins local release artifacts in the approved deployment.
// The key and bootstrap pins must come from independently trusted release
// metadata. A saved review never proves that the files are still available or
// grants permission to install them.
type HostExecutorReview struct {
	Schema           string `json:"schema"`
	Version          string `json:"version"`
	BootstrapSHA256  string `json:"bootstrapSha256"`
	ArchiveSHA256    string `json:"archiveSha256"`
	BundleSHA256     string `json:"bundleSha256"`
	ReleaseKeySHA256 string `json:"releaseKeySha256"`
	SignatureSHA256  string `json:"signatureSha256"`
	Files            int    `json:"files"`
}

func executorHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ReviewHostExecutor performs local signature and byte validation before any
// provider access. It retains hashes only, never paths, keys or executable bytes.
func ReviewHostExecutor(ctx context.Context, executable, archive, key []byte, bootstrapPin, keyPin string) (HostExecutorReview, error) {
	if ctx == nil || ctx.Err() != nil || !reviewHash.MatchString(bootstrapPin) || !reviewHash.MatchString(keyPin) || executorHash(key) != keyPin || len(archive) > 129<<20 {
		return HostExecutorReview{}, rejected("independent host release pins or payload unavailable")
	}
	bundle, err := hostinstall.ReadArchive(ctx, key, bytes.NewReader(archive))
	if err != nil || hosttransport.VerifyBootstrapPayload(ctx, executable, archive, key, bootstrapPin, bundle.Digest()) != nil {
		return HostExecutorReview{}, rejected("host executor payload or signature rejected")
	}
	signature, files := bundle.VerificationMetadata()
	r := HostExecutorReview{"HostExecutorReviewV1", bundle.Version(), bootstrapPin, executorHash(archive), bundle.Digest(), keyPin, signature, files}
	if !r.valid() {
		return HostExecutorReview{}, rejected("unsupported host executor release")
	}
	return r, nil
}

func (r HostExecutorReview) valid() bool {
	if r.Schema != "HostExecutorReviewV1" || (r.Version != "0.1.1" && r.Version != "0.1.1-dev") || r.Files < 3 || r.Files > 64 {
		return false
	}
	for _, pin := range []string{r.BootstrapSHA256, r.ArchiveSHA256, r.BundleSHA256, r.ReleaseKeySHA256, r.SignatureSHA256} {
		if !reviewHash.MatchString(pin) {
			return false
		}
	}
	return true
}

// HostExecutor requires a current review and returns a detached value. The
// executor must revalidate actual payloads against every pin before dispatch.
func (p Plan) HostExecutor(at time.Time) (HostExecutorReview, error) {
	review, err := p.Review(at)
	var wire planWire
	if err != nil || review.Validity != "current" || json.Unmarshal(p.encoded, &wire) != nil || wire.HostExecutor == nil || !wire.HostExecutor.valid() {
		return HostExecutorReview{}, rejected("current host executor review required; regenerate plan with release artifacts")
	}
	return *wire.HostExecutor, nil
}

// HostBootstrapInputs derives the exact login/installation scope from the
// reviewed first-boot producer and installation profile. It is not VM custody.
type HostBootstrapInputs struct {
	Account, Project, Region, Zone, Instance, ServiceAccount, StackDirectory, Nonce string
	DataDisk, DataDevice, DataMount                                                 string
	DataSizeGiB                                                                     int64
	Executor                                                                        HostExecutorReview
}

func (p Plan) HostBootstrap(at time.Time) (HostBootstrapInputs, error) {
	executor, err := p.HostExecutor(at)
	if err != nil {
		return HostBootstrapInputs{}, err
	}
	var wire planWire
	if json.Unmarshal(p.encoded, &wire) != nil || wire.InstanceRequest == nil || len(wire.HostInstallation) == 0 {
		return HostBootstrapInputs{}, rejected("reviewed host installation missing")
	}
	manifest, err := config.DecodeManifest(wire.Manifest)
	if err != nil {
		return HostBootstrapInputs{}, err
	}
	c, err := config.ProvisioningConfigurationFromManifest(manifest)
	if err != nil {
		return HostBootstrapInputs{}, err
	}
	var installation struct {
		StackDirectory string `json:"stackDirectory"`
		DataMount      string `json:"dataMount"`
	}
	if json.Unmarshal(wire.HostInstallation, &installation) != nil || installation.StackDirectory == "" || installation.DataMount == "" {
		return HostBootstrapInputs{}, rejected("installation stack missing")
	}
	nonce, err := bootAnnouncementNonce(c, wire.Account, wire.InventoryRevision, wire.CreatedAt)
	if err != nil {
		return HostBootstrapInputs{}, err
	}
	var host struct {
		Spec struct {
			Host struct {
				DataDisk struct {
					DeviceName string `json:"deviceName"`
				} `json:"dataDisk"`
			} `json:"host"`
		} `json:"spec"`
	}
	if json.Unmarshal(wire.Manifest, &host) != nil || host.Spec.Host.DataDisk.DeviceName == "" {
		return HostBootstrapInputs{}, rejected("approved data device missing")
	}
	return HostBootstrapInputs{
		Account: wire.Account, Project: c.Project(), Region: c.Region(), Zone: c.Zone(),
		Instance: c.Instance(), ServiceAccount: c.HostServiceAccount(), StackDirectory: installation.StackDirectory,
		Nonce: nonce, DataDisk: c.DataDisk(), DataDevice: host.Spec.Host.DataDisk.DeviceName,
		DataMount: installation.DataMount, DataSizeGiB: c.DataDiskGiB(), Executor: executor,
	}, nil
}
