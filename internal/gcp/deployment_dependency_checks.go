// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

// providerMutations counts dispatched provider mutations of this process by
// resource kind. A dependency check is reused only while no mutation of a kind
// it depends on has been dispatched since it was made; "all" (deletions and
// any uncategorized mutation) invalidates every check.
var providerMutations sync.Map // kind -> *atomic.Uint64

func noteProviderMutation(kind string) {
	counter, _ := providerMutations.LoadOrStore(kind, new(atomic.Uint64))
	counter.(*atomic.Uint64).Add(1)
}

// mutationVersion sums the mutation counters of the given kinds and "all".
func mutationVersion(kinds []string) uint64 {
	var sum uint64
	for _, kind := range append([]string{"all"}, kinds...) {
		if counter, ok := providerMutations.Load(kind); ok {
			sum += counter.(*atomic.Uint64).Load()
		}
	}
	return sum
}

// Dependency kinds of each cached check: everything that check reads.
var (
	computeKinds = []string{"network", "router", "address", "identity", "firewall", "disk", "instance", "iam"}
	// A VM attaches to the address, disks and NAT, so "instance" is in each.
	routerKinds   = []string{"network", "router", "instance"}
	addressKinds  = []string{"network", "router", "address", "instance"}
	ancestryKinds = []string{"network", "router", "address", "identity", "instance"}
	firewallKinds = []string{"network", "router", "address", "identity", "firewall", "instance"}
	diskKinds     = []string{"network", "router", "address", "identity", "firewall", "disk", "instance"}
	// The DR delegation changes the transfer identity's own allow policy.
	identityKinds = []string{"identity", "iam", "transfer"}
	storageKinds  = []string{"backup", "iam", "control", "transfer"}
	escrowKinds   = []string{"escrow", "iam", "identity"}
	policyKinds   = []string{"control"}
)

// dependencyChecks memoizes verified dependency observations of one apply.
// Every stage still requires each dependency to be observed, but a check made
// within the evidence lifetime and before no later provider mutation of this
// process is reused instead of re-read: re-reading every earlier resource
// twice at every stage made a live apply take hours (owner decision
// 2026-10-12). A failed check is never stored.
type dependencyChecks struct {
	mu      sync.Mutex
	entries map[string]dependencyCheck
	seeds   *policySeedCheck
}

type dependencyCheck struct {
	raw       []byte
	at        time.Time
	mutations uint64
}

func (p *approvedPrivateNetwork) reuseCheck(key string, kinds []string, read func() ([]byte, error)) ([]byte, error) {
	c := p.owner.store.read
	started, mutations := c.clock().UTC(), mutationVersion(kinds)
	p.checks.mu.Lock()
	cached, ok := p.checks.entries[key]
	p.checks.mu.Unlock()
	// Within one apply a dependency check is reused until this run mutates a
	// kind it reads (owner decision 2026-10-13: trust what this run created).
	if ok && cached.mutations == mutations && !started.Before(cached.at) {
		return bytes.Clone(cached.raw), nil
	}
	raw, err := read()
	if err != nil {
		p.checks.mu.Lock()
		delete(p.checks.entries, key)
		p.checks.mu.Unlock()
		return raw, err
	}
	p.checks.mu.Lock()
	if p.checks.entries == nil {
		p.checks.entries = map[string]dependencyCheck{}
	}
	// The observation is dated from its start, before any of its reads.
	p.checks.entries[key] = dependencyCheck{bytes.Clone(raw), started, mutations}
	p.checks.mu.Unlock()
	return raw, nil
}

func (p *approvedPrivateNetwork) addressDependencies(ctx context.Context, until time.Time) ([]byte, error) {
	return p.reuseCheck("address", addressKinds, func() ([]byte, error) { return p.addressDependenciesUncached(ctx, until) })
}
func (p *approvedPrivateNetwork) routerDependencies(ctx context.Context, until time.Time) ([]byte, error) {
	return p.reuseCheck("router", routerKinds, func() ([]byte, error) { return p.routerDependenciesUncached(ctx, until) })
}
func (p *approvedPrivateNetwork) firewallDependencies(ctx context.Context) ([]byte, error) {
	return p.reuseCheck("firewall", firewallKinds, func() ([]byte, error) { return p.firewallDependenciesUncached(ctx) })
}
func (p *approvedPrivateNetwork) diskDependencies(ctx context.Context, kind string) ([]byte, error) {
	return p.reuseCheck("disk/"+kind, diskKinds, func() ([]byte, error) { return p.diskDependenciesUncached(ctx, kind) })
}
func (p *approvedPrivateNetwork) hostAccessDependencies(ctx context.Context) ([]byte, error) {
	return p.reuseCheck("host-access", computeKinds, func() ([]byte, error) { return p.hostAccessDependenciesUncached(ctx) })
}
func (p *approvedPrivateNetwork) identityDependencies(ctx context.Context, kind string) ([]byte, error) {
	return p.reuseCheck("identity-dependencies/"+kind, ancestryKinds, func() ([]byte, error) { return p.identityDependenciesUncached(ctx, kind) })
}
func (p *approvedPrivateNetwork) readIdentityIncarnation(ctx context.Context, target sdkIdentityInsertTarget, original provisionedIdentityWire) ([]byte, error) {
	return p.reuseCheck("identity/"+target.ResourceID+"/"+original.UniqueID, identityKinds, func() ([]byte, error) { return p.readIdentityIncarnationUncached(ctx, target, original) })
}
func (p *approvedPrivateNetwork) instanceDependencies(ctx context.Context, vm *instanceSubmission) ([]byte, error) {
	key := "instance/unused"
	if vm != nil {
		key = "instance/" + vm.instanceID
	}
	return p.reuseCheck(key, computeKinds, func() ([]byte, error) { return p.instanceDependenciesUncached(ctx, vm) })
}
func (p *approvedPrivateNetwork) verifyRouterReadback(ctx context.Context, s routerSubmission, operation []byte) ([]byte, error) {
	return p.reuseCheck("router-readback/"+backupHash(operation), routerKinds, func() ([]byte, error) { return p.verifyRouterReadbackUncached(ctx, s, operation) })
}
func (p *approvedPrivateNetwork) readOriginalBackupBucket(ctx context.Context, common commandContext, class string) ([]byte, error) {
	return p.reuseCheck("backup-bucket/"+class+"/"+common.zone, storageKinds, func() ([]byte, error) { return p.readOriginalBackupBucketUncached(ctx, common, class) })
}
func (p *approvedPrivateNetwork) readOriginalEscrowRole(ctx context.Context, common commandContext) ([]byte, error) {
	return p.reuseCheck("escrow-role", escrowKinds, func() ([]byte, error) { return p.readOriginalEscrowRoleUncached(ctx, common) })
}
func (p *approvedPrivateNetwork) readOriginalEscrowSecret(ctx context.Context, common commandContext, key string) ([]byte, error) {
	return p.reuseCheck("escrow-secret/"+key, escrowKinds, func() ([]byte, error) { return p.readOriginalEscrowSecretUncached(ctx, common, key) })
}
func (p *approvedPrivateNetwork) readOriginalHostRole(ctx context.Context, common commandContext, s *deploymentHostAccessStage) ([]byte, error) {
	return p.reuseCheck(fmt.Sprintf("host-role/%p", s), identityKinds, func() ([]byte, error) { return p.readOriginalHostRoleUncached(ctx, common, s) })
}

// readPolicySeeds is the stage admissions' verified policy pair, reused like
// any other dependency check. The seeds never change after creation.
func (p *approvedPrivateNetwork) readPolicySeeds(ctx context.Context) ([2]*control.StoredObject, error) {
	c := p.owner.store.read
	started, mutations := c.clock().UTC(), mutationVersion(policyKinds)
	p.checks.mu.Lock()
	cached := p.checks.seeds
	p.checks.mu.Unlock()
	if cached != nil && cached.mutations == mutations && !started.Before(cached.at) {
		return cloneStoredPair(cached.objects), nil
	}
	objects, err := p.policy.ReadPolicySeeds(ctx)
	p.checks.mu.Lock()
	defer p.checks.mu.Unlock()
	p.checks.seeds = nil
	if err != nil {
		return objects, err
	}
	p.checks.seeds = &policySeedCheck{cloneStoredPair(objects), started, mutations}
	return objects, nil
}

type policySeedCheck struct {
	objects   [2]*control.StoredObject
	at        time.Time
	mutations uint64
}

func cloneStoredPair(in [2]*control.StoredObject) [2]*control.StoredObject {
	var out [2]*control.StoredObject
	for i, o := range in {
		if o != nil {
			out[i] = &control.StoredObject{Descriptor: o.Descriptor, Content: bytes.Clone(o.Content)}
		}
	}
	return out
}

// identityReuse memoizes successful identity snapshots (account, project,
// project number and, when guarded, the deletion guard) of one long
// operation, under the same rules as dependency checks: within the evidence
// lifetime and before no later provider mutation of this process.
type identityReuse struct {
	mu      sync.Mutex
	entries map[string]identitySnapshotEntry
}

type identitySnapshotEntry struct {
	result    runner.Result
	at        time.Time
	mutations uint64
}

// reuseIdentities enables identity snapshot reuse for this client's
// remaining operation.
func (c *ReadClient) reuseIdentities() {
	if c != nil && c.identities == nil {
		c.identities = &identityReuse{entries: map[string]identitySnapshotEntry{}}
	}
}

func (c *ReadClient) identitySnapshot(ctx context.Context, runtime sdkRuntime, target sdkIdentitySnapshotTarget) (runner.Result, error) {
	return c.reusedRead(ctx, "identity", target, identityKinds, func() (runner.Result, error) {
		if c.googleIdentity != nil {
			return c.googleIdentitySnapshot(ctx, runtime, target)
		}
		return c.boundary.runSDKIdentitySnapshot(ctx, c.identitySnapshotRequest(), runtime, target)
	})
}

// reusedRead runs one fixed provider read, or, while reuse is enabled for a
// long operation, returns its successful result made before no later
// provider mutation of the given kinds (nil kinds: any mutation but the
// lock's own writes).
func (c *ReadClient) reusedRead(ctx context.Context, family string, target any, kinds []string, run func() (runner.Result, error)) (runner.Result, error) {
	return c.reusedReadFor(ctx, family, target, kinds, 0, run)
}

type freshReadsKey struct{}

// withFreshReads makes every reusable read under ctx observe the provider
// again (and store its result for later reuse).
func withFreshReads(ctx context.Context) context.Context {
	return context.WithValue(ctx, freshReadsKey{}, true)
}

// reusedReadFor is reusedRead with an optional lifetime (0: the whole
// operation, until a relevant mutation).
func (c *ReadClient) reusedReadFor(ctx context.Context, family string, target any, kinds []string, lifetime time.Duration, run func() (runner.Result, error)) (runner.Result, error) {
	reuse := c.identities
	if reuse == nil {
		return run()
	}
	encoded, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, err
	}
	key := family + "/" + string(encoded)
	version := func() uint64 {
		if kinds == nil {
			return mutationVersionAll()
		}
		return mutationVersion(kinds)
	}
	started, mutations := c.clock().UTC(), version()
	reuse.mu.Lock()
	cached, ok := reuse.entries[key]
	reuse.mu.Unlock()
	if ok && cached.mutations == mutations && !started.Before(cached.at) && (lifetime == 0 || started.Sub(cached.at) < lifetime) && ctx != nil && ctx.Err() == nil && ctx.Value(freshReadsKey{}) == nil {
		result := cached.result
		result.Stdout = bytes.Clone(result.Stdout)
		return result, nil
	}
	result, err := run()
	reuse.mu.Lock()
	defer reuse.mu.Unlock()
	delete(reuse.entries, key)
	if err == nil && result.Stderr.String() == "" && ctx != nil && ctx.Err() == nil {
		stored := result
		stored.Stdout = bytes.Clone(result.Stdout)
		reuse.entries[key] = identitySnapshotEntry{stored, started, mutations}
	}
	return result, err
}

// forgetReads drops every reused read of this operation, so the next reads
// observe the provider again.
func (c *ReadClient) forgetReads() {
	if c.identities == nil {
		return
	}
	c.identities.mu.Lock()
	c.identities.entries = map[string]identitySnapshotEntry{}
	c.identities.mu.Unlock()
}

// forgetChecks drops every reused dependency check and provider read, for
// the final inventory that must observe everything again.
func (p *approvedPrivateNetwork) forgetChecks() {
	p.checks.mu.Lock()
	p.checks.entries, p.checks.seeds = nil, nil
	p.checks.mu.Unlock()
	p.owner.store.read.forgetReads()
}

// forgetRead drops a reused read, such as an operation still running.
func (c *ReadClient) forgetRead(family string, target any) {
	if c.identities == nil {
		return
	}
	encoded, err := json.Marshal(target)
	if err != nil {
		return
	}
	c.identities.mu.Lock()
	delete(c.identities.entries, family+"/"+string(encoded))
	c.identities.mu.Unlock()
}

// mutationVersionAll sums every mutation counter except lock writes:
// permission decisions move with project, bucket, secret and identity IAM
// alike, never with the environment lock's own renewals.
func mutationVersionAll() uint64 {
	var sum uint64
	providerMutations.Range(func(kind, counter any) bool {
		if kind != "lock" {
			sum += counter.(*atomic.Uint64).Load()
		}
		return true
	})
	return sum
}
