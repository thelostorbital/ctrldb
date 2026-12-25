// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

var errPreparation = errors.New("host initialization preparation invalid, consumed or unapproved")

// PreparedInitialization holds host-generated private material in this process.
// Only the public CA and exact request are exposed for controller review. It
// performs no writes before Acquire and cannot substitute for controller approval.
// Keep this handle on the target host; never serialize it or copy it.
type PreparedInitialization struct {
	mu                                                    sync.Mutex
	request                                               Request
	input                                                 InitializationInputs
	claim                                                 *Claim
	acquisitionAttempted, initializationAttempted, closed bool
}

// PrepareInitialization performs the public-CA exchange's host half. The caller
// supplies an otherwise complete request with an EMPTY CA hash; the generated
// CA fills that binding before the controller signs admission. Generation does
// not validate cloud ownership and is never permission to acquire a claim.
func PrepareInitialization(ctx context.Context, request Request, engine host.EngineFiles, address netip.Addr, runtimeDirectory string, now time.Time, caLifetime, serverLifetime time.Duration) (*PreparedInitialization, error) {
	if ctx == nil || ctx.Err() != nil || request.CASHA256 != "" || engine.SHA256() == "" || request.EngineSHA256 != engine.SHA256() || !address.Is4() || !address.IsPrivate() || !filepath.IsAbs(runtimeDirectory) || filepath.Clean(runtimeDirectory) != runtimeDirectory || !slices.Equal(request.Scripts, []string{"mdb-rs-init", "mdb-root-init", "mdb-pbm-init"}) {
		return nil, errPreparation
	}
	// This temporary syntax value never escapes or authorizes a mutation.
	request.CASHA256 = hex.EncodeToString(make([]byte, 32))
	if !validRequest(request, now) {
		return nil, errPreparation
	}
	authority, err := host.NewAuthority(now, caLifetime)
	if err != nil {
		return nil, errPreparation
	}
	server, err := authority.IssueServer(request.MemberDNS, address, now, serverLifetime)
	if err != nil {
		return nil, errPreparation
	}
	rootPassword, err := host.NewDatabasePassword()
	if err != nil {
		return nil, errPreparation
	}
	pbmPassword, err := host.NewDatabasePassword()
	if err != nil {
		return nil, errPreparation
	}
	replicaKey, err := host.NewReplicaKey()
	if err != nil {
		return nil, errPreparation
	}
	if ctx.Err() != nil {
		return nil, errPreparation
	}
	ca := authority.CertificatePEM()
	digest := sha256.Sum256(ca)
	request.CASHA256 = hex.EncodeToString(digest[:])
	request.Scripts = slices.Clone(request.Scripts)
	return &PreparedInitialization{request: request, input: InitializationInputs{
		Engine: engine, PrivateIP: address, RuntimeDirectory: runtimeDirectory, AuthorityKey: authority.EscrowKey(),
		Jobs:  Materials{CA: ca, RootPassword: rootPassword, PBMPassword: pbmPassword},
		Mongo: MongoMaterials{CA: slices.Clone(ca), ServerPEM: server, ReplicaKey: replicaKey},
	}}, nil
}
func (p *PreparedInitialization) Request() (Request, error) {
	if p == nil {
		return Request{}, errPreparation
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return Request{}, errPreparation
	}
	r := p.request
	r.Scripts = slices.Clone(r.Scripts)
	return r, nil
}
func (p *PreparedInitialization) CertificatePEM() ([]byte, error) {
	if p == nil {
		return nil, errPreparation
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, errPreparation
	}
	return slices.Clone(p.input.Jobs.CA), nil
}

// Acquire admits exactly the request returned to the controller, including the
// generated CA hash. One attempt only: an ambiguous acquisition cannot be retried.
// Return the original claim so its signed ownership refresh channel can remain
// active while Initialize runs. Claim.Close never clears the durable fence.
func (p *PreparedInitialization) Acquire(ctx context.Context, root *os.Root, admission *VerifiedAdmission, releaseKey []byte, now time.Time) (*Claim, error) {
	if p == nil {
		return nil, errPreparation
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.acquisitionAttempted || admission == nil || !admission.matches(p.request, now) {
		return nil, errPreparation
	}
	p.acquisitionAttempted = true
	claim, err := AcquireAdmitted(ctx, root, admission, releaseKey, now)
	if err != nil {
		return nil, err
	}
	p.claim = claim
	return claim, nil
}
func (p *PreparedInitialization) Initialize(ctx context.Context) (*InitializedHost, error) {
	if p == nil {
		return nil, errPreparation
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.claim == nil || p.initializationAttempted {
		return nil, errPreparation
	}
	p.initializationAttempted = true
	return p.claim.Initialize(ctx, p.input)
}

// Close drops local material references and closes the claim descriptor. It
// neither removes durable state nor stops services nor certifies cleanup.
func (p *PreparedInitialization) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	p.input = InitializationInputs{}
	if p.claim != nil {
		return p.claim.Close()
	}
	return nil
}
