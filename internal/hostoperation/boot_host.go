// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/netip"
	"os"
	"runtime"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/hostvolume"
)

// BootHostObservation reports read-only prerequisite checks, never permission
// to start services or release an operation. Activation and revocation/fence
// verification must be performed by the startup coordinator independently.
type BootHostObservation struct {
	Schema                string                  `json:"schema"`
	AuthorizationSHA256   string                  `json:"authorizationSHA256"`
	Resources             BootResourceObservation `json:"resources"`
	Volume                hostvolume.Receipt      `json:"volume"`
	BundleSHA256          string                  `json:"bundleSHA256"`
	RuntimeSHA256         string                  `json:"runtimeSHA256"`
	CertificateSHA256     string                  `json:"certificateSHA256"`
	EffectiveTLSExpiresAt time.Time               `json:"effectiveTLSExpiresAt"`
	ObservedAt            time.Time               `json:"observedAt"`
	ValidUntil            time.Time               `json:"validUntil"`
}

// InspectHost composes the concrete native read-only checks. It never starts a
// daemon, mounts a disk, changes files or credentials, or adopts an old claim.
// Release trust/version must come from the installed agent's independent trust
// anchor, not from the boot authorization or an adjacent untrusted key file.
func (s *SignedBootAuthorization) InspectHost(ctx context.Context, root *os.Root, releaseKey []byte, version string) (BootHostObservation, error) {
	fail := func() (BootHostObservation, error) { return BootHostObservation{}, errBootAuthorization }
	if s == nil || ctx == nil || ctx.Err() != nil || root == nil || version == "" || len(releaseKey) == 0 || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	started := time.Now().UTC()
	verified, err := VerifyBootAuthorization(s.key, s.document, s.signature, started)
	if err != nil || verified.CheckConfigurationFiles(ctx, root) != nil {
		return fail()
	}
	c := verified.grant.Configuration
	if _, err := CheckMongoKernel(ctx); err != nil {
		return fail()
	}
	bundle, err := hostinstall.Inspect(ctx, root, releaseKey)
	if err != nil || bundle.Version() != version || bundle.Digest() != c.BundleSHA256 {
		return fail()
	}
	installed, err := hostruntime.Inspect(ctx)
	if err != nil {
		return fail()
	}
	defer installed.Close()
	if installed.SHA256() != c.RuntimeSHA256 {
		return fail()
	}
	layout, err := hostlayout.New(c.StackDirectory, c.DataMount)
	if err != nil {
		return fail()
	}
	volume, err := hostvolume.Inspect(ctx, layout, c.Resources.DataDisk.DeviceName, c.FilesystemUUID)
	if err != nil {
		return fail()
	}
	defer volume.Close()
	metadata := metadataClient()
	defer metadata.CloseIdleConnections()
	request := c.Resources.request()
	request.MemberDNS = c.MemberDNS
	address, err := netip.ParseAddr(c.PrivateAddress)
	if err != nil || verifyMongoNetwork(ctx, metadata, request, address) != nil {
		return fail()
	}
	resources, err := ObserveBootResources(ctx, c.Resources)
	if err != nil {
		return fail()
	}
	certificate, expires, err := inspectBootTLS(ctx, root, c, time.Now().UTC())
	if err != nil || installed.Revalidate(ctx) != nil || volume.Revalidate(ctx) != nil || verified.CheckConfigurationFiles(ctx, root) != nil {
		return fail()
	}
	current, err := hostinstall.Inspect(ctx, root, releaseKey)
	if err != nil || current.Digest() != bundle.Digest() || current.Version() != version || verifyMongoNetwork(ctx, metadata, request, address) != nil || volume.Revalidate(ctx) != nil || installed.Revalidate(ctx) != nil {
		return fail()
	}
	now := time.Now().UTC()
	until := resources.ValidUntil
	if expires.Before(until) {
		until = expires
	}
	if ctx.Err() != nil || now.Before(started) || now.Before(resources.ObservedAt) || !now.Before(until) || verifyVisibleBootRoot(root) != nil {
		return fail()
	}
	return BootHostObservation{"HostBootPrerequisitesV1", verified.SHA256(), resources, volume.Receipt(), bundle.Digest(), installed.SHA256(), certificate, expires, now, until}, nil
}

func inspectBootTLS(ctx context.Context, root *os.Root, c BootConfiguration, now time.Time) (string, time.Time, error) {
	if ctx == nil || ctx.Err() != nil || root == nil || !c.valid() {
		return "", time.Time{}, errBootAuthorization
	}
	materials := make(map[string][]byte, 3)
	defer func() {
		for _, data := range materials {
			clear(data)
		}
	}()
	for _, index := range []int{3, 5, 6} {
		file := c.Files[index]
		data, err := readBootMaterial(root, file)
		if err != nil {
			return "", time.Time{}, errBootAuthorization
		}
		materials[file.Path] = data
	}
	if !validMongoReplicaKey(materials["secrets/mongod-keyfile"]) || ctx.Err() != nil {
		return "", time.Time{}, errBootAuthorization
	}
	address, err := netip.ParseAddr(c.PrivateAddress)
	if err != nil {
		return "", time.Time{}, errBootAuthorization
	}
	fingerprint, expires, err := checkMongoCertificate(materials["tls/mongod/ca.pem"], materials["tls/mongod/mongod.pem"], c.MemberDNS, address, now, now)
	if err != nil || ctx.Err() != nil {
		return "", time.Time{}, errBootAuthorization
	}
	return fingerprint, expires, nil
}

// Owner/directory checks bracket this read in InspectHost. The bytes used for
// certificate parsing must themselves match the signed digest, not a prior read.
func readBootMaterial(root *os.Root, expected BootFileDigest) ([]byte, error) {
	before, err := root.Lstat(expected.Path)
	if err != nil || before.Mode() != 0400 || before.Size() < 1 || before.Size() > 32<<10 {
		return nil, errBootAuthorization
	}
	file, err := root.Open(expected.Path)
	if err != nil {
		return nil, errBootAuthorization
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) || opened.Mode() != 0400 {
		return nil, errBootAuthorization
	}
	data, readErr := io.ReadAll(io.LimitReader(file, (32<<10)+1))
	sum := sha256.Sum256(data)
	after, statErr := root.Lstat(expected.Path)
	if readErr != nil || statErr != nil || int64(len(data)) != before.Size() || hex.EncodeToString(sum[:]) != expected.SHA256 || !os.SameFile(before, after) || after.Mode() != 0400 || file.Close() != nil {
		clear(data)
		return nil, errBootAuthorization
	}
	return data, nil
}
