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
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/hostvolume"
	"github.com/thelostorbital/ctrldb/internal/walltime"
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
	custody, err := s.retainHost(ctx, root, releaseKey, version)
	if err != nil {
		return BootHostObservation{}, err
	}
	defer custody.close()
	return custody.observation, nil
}

// bootHostCustody retains native runtime and mounted-volume handles plus the
// original configuration identities. This is read-only custody, not startup
// authority: the coordinator must also retain enrollment, activation, operation
// fences and exclusive automation ownership through every effect.
type bootHostCustody struct {
	mu             sync.Mutex
	root           *os.Root
	proof          *SignedBootAuthorization
	configuration  *bootConfigurationCustody
	runtime        *hostruntime.Installation
	volume         *hostvolume.Volume
	releaseKey     []byte
	version        string
	observation    BootHostObservation
	closed, failed bool
}

func (c *bootHostCustody) close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	if c.runtime != nil {
		c.runtime.Close()
	}
	if c.volume != nil {
		c.volume.Close()
	}
	clear(c.releaseKey)
	c.releaseKey = nil
}

// Fresh provider, TLS and release observations cannot replace retained local
// custody. Recheck both before and after the fresh observation. Any refusal
// permanently invalidates this handle; restored paths do not revive it.
func (c *bootHostCustody) revalidate(ctx context.Context) error {
	if c == nil {
		return errBootAuthorization
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	fail := func() error { c.failed = true; return errBootAuthorization }
	if c.closed || c.failed || ctx == nil || ctx.Err() != nil || c.root == nil || c.proof == nil || c.runtime == nil || c.volume == nil || c.configuration == nil {
		return fail()
	}
	if c.configuration.revalidate(ctx) != nil || c.runtime.Revalidate(ctx) != nil || c.volume.Revalidate(ctx) != nil {
		return fail()
	}
	current, err := c.proof.InspectHost(ctx, c.root, c.releaseKey, c.version)
	if err != nil || current.ObservedAt.Before(c.observation.ObservedAt) || current.AuthorizationSHA256 != c.observation.AuthorizationSHA256 || current.BundleSHA256 != c.observation.BundleSHA256 || current.RuntimeSHA256 != c.observation.RuntimeSHA256 || current.CertificateSHA256 != c.observation.CertificateSHA256 || current.EffectiveTLSExpiresAt != c.observation.EffectiveTLSExpiresAt || current.Volume != c.observation.Volume || c.configuration.revalidate(ctx) != nil || c.runtime.Revalidate(ctx) != nil || c.volume.Revalidate(ctx) != nil || ctx.Err() != nil {
		return fail()
	}
	c.observation = current
	return nil
}

// bootHostReuseMargin leaves a reused inspection time to serve the step it
// admits before its own validity ends.
const bootHostReuseMargin = 5 * time.Second

// reusable reports whether a completed inspection is still inside its own
// validity (30 seconds from its provider reads), less the margin.
func (o BootHostObservation) reusable(now time.Time) bool {
	return !o.ObservedAt.IsZero() && !now.Before(o.ObservedAt) && now.Before(o.ValidUntil.Add(-bootHostReuseMargin))
}

// recheck verifies the retained configuration, runtime and volume, and repeats
// the full host inspection only once the last one nears the end of its own
// validity, as an ordinary boot does before each manager effect. The full
// inspection reads the provider and hashes the 250 MB runtime again (about 3 s
// on a real host); live attempts 176, 177 and 179 spent the stop window on
// repeating it. Callers that need a new inspection use revalidate.
func (c *bootHostCustody) recheck(ctx context.Context) error {
	if c == nil {
		return errBootAuthorization
	}
	c.mu.Lock()
	if c.closed || c.failed || ctx == nil || ctx.Err() != nil || c.root == nil || c.proof == nil || c.runtime == nil || c.volume == nil || c.configuration == nil ||
		c.configuration.revalidate(ctx) != nil || c.runtime.Revalidate(ctx) != nil || c.volume.Revalidate(ctx) != nil || ctx.Err() != nil {
		c.failed = true
		c.mu.Unlock()
		return errBootAuthorization
	}
	reuse := c.observation.reusable(walltime.Now())
	c.mu.Unlock()
	if reuse {
		return nil
	}
	return c.revalidate(ctx)
}

func (s *SignedBootAuthorization) retainHost(ctx context.Context, root *os.Root, releaseKey []byte, version string) (*bootHostCustody, error) {
	fail := func() (*bootHostCustody, error) { return nil, errBootAuthorization }
	if s == nil || ctx == nil || ctx.Err() != nil || root == nil || version == "" || len(releaseKey) == 0 || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	started := walltime.Now()
	verified, err := VerifyBootAuthorization(s.key, s.document, s.signature, started)
	if err != nil {
		return fail()
	}
	configuration, err := verified.retainConfigurationFiles(ctx, root)
	if err != nil {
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
	retained := false
	defer func() {
		if !retained {
			installed.Close()
		}
	}()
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
	defer func() {
		if !retained {
			volume.Close()
		}
	}()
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
	certificate, expires, err := inspectBootTLS(ctx, root, c, walltime.Now())
	if err != nil || installed.Revalidate(ctx) != nil || volume.Revalidate(ctx) != nil || configuration.revalidate(ctx) != nil {
		return fail()
	}
	current, err := hostinstall.Inspect(ctx, root, releaseKey)
	if err != nil || current.Digest() != bundle.Digest() || current.Version() != version || verifyMongoNetwork(ctx, metadata, request, address) != nil || volume.Revalidate(ctx) != nil || installed.Revalidate(ctx) != nil {
		return fail()
	}
	now := walltime.Now()
	until := resources.ValidUntil
	if expires.Before(until) {
		until = expires
	}
	if ctx.Err() != nil || now.Before(started) || now.Before(resources.ObservedAt) || !now.Before(until) || configuration.revalidate(ctx) != nil {
		return fail()
	}
	observation := BootHostObservation{"HostBootPrerequisitesV1", verified.SHA256(), resources, volume.Receipt(), bundle.Digest(), installed.SHA256(), certificate, expires, now, until}
	retained = true
	return &bootHostCustody{root: root, proof: verified, configuration: configuration, runtime: installed, volume: volume, releaseKey: append([]byte(nil), releaseKey...), version: version, observation: observation}, nil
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
