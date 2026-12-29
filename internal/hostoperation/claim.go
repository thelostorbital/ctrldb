// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package hostoperation persists the host-side operation fence. A process crash
// or expired approval does not remove it: outstanding provider work must be
// reconciled before any later operation can be admitted.
package hostoperation

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostcatalog"
	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/hostsession"
	"github.com/thelostorbital/ctrldb/internal/hostvolume"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

const claimName = "database.claim.json"

var replicaPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
var memberPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

var operationPattern = regexp.MustCompile(`^op-[0-9a-f]{16}$`)
var hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var projectPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
var zonePattern = regexp.MustCompile(`^[a-z]+(?:-[a-z0-9]+)+[0-9]-[a-z]$`)
var devicePattern = regexp.MustCompile(`^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var instancePattern = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)

// BootDevice and DataDevice bind guest attachment names only. They are not
// provider disk incarnations or proof that DataDevice is mounted at the data path.
// The controller must verify exact disk IDs and attachments before dispatch.
type Request struct {
	// Optional for stack-only operations; each pin is mandatory before its
	// corresponding PBM or escrow mutation.
	// Supplied over the original authenticated operation admission channel.
	EscrowControllerKeySHA256 string    `json:"escrowControllerKeySHA256,omitempty"`
	PBMControllerKeySHA256    string    `json:"pbmControllerKeySHA256,omitempty"`
	FilesystemUUID            string    `json:"filesystemUUID"`
	OperationID               string    `json:"operationId"`
	Project                   string    `json:"project"`
	Zone                      string    `json:"zone"`
	InstanceID                string    `json:"instanceId"`
	BootDevice                string    `json:"bootDevice"`
	DataDevice                string    `json:"dataDevice"`
	ManifestSHA256            string    `json:"manifestSHA256"`
	PlanSHA256                string    `json:"planSHA256"`
	BundleSHA256              string    `json:"bundleSHA256"`
	EngineSHA256              string    `json:"engineSHA256"`
	CASHA256                  string    `json:"caSHA256"`
	ReplicaSet                string    `json:"replicaSet"`
	MemberDNS                 string    `json:"memberDNS"`
	Scripts                   []string  `json:"scripts"`
	ExpiresAt                 time.Time `json:"expiresAt"`
}
type record struct {
	Admission json.RawMessage `json:"admission,omitempty"`
	Schema    string          `json:"schema"`
	Request   Request         `json:"request"`
	Nonce     string          `json:"nonce"`
	CreatedAt time.Time       `json:"createdAt"`
}
type Claim struct {
	controller              *controllerOwnership
	nativeKernelChecked     bool
	mu                      sync.Mutex
	root                    *os.Root
	file                    *os.File
	info                    os.FileInfo
	data                    []byte
	record                  record
	bundle                  hostinstall.Bundle
	active                  string
	key                     []byte
	metadata                *http.Client
	initializationAttempted bool
	runtimeInstallAttempted bool
}

func acquireOnHost(ctx context.Context, root *os.Root, request Request, trustedKey []byte, now time.Time, client *http.Client) (*Claim, error) {
	return acquireOnHostAdmitted(ctx, root, request, trustedKey, now, client, nil)
}

func acquireOnHostAdmitted(ctx context.Context, root *os.Root, request Request, trustedKey []byte, now time.Time, client *http.Client, admission *VerifiedAdmission) (*Claim, error) {
	if admission != nil && !admission.matches(request, now) {
		return nil, errAdmission
	}
	if ctx == nil || root == nil || ctx.Err() != nil || !validRequest(request, now) {
		return nil, errors.New("invalid host operation request")
	}
	ctx, cancel := context.WithTimeout(ctx, request.ExpiresAt.Sub(now))
	defer cancel()
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !hostfs.RootOwnedByCurrentUser(root) {
		return nil, errors.New("unsafe host operation root")
	}
	bundle, err := hostinstall.Inspect(ctx, root, trustedKey)
	if err != nil || bundle.Digest() != request.BundleSHA256 {
		return nil, errors.New("host release does not match approved operation")
	}
	for _, id := range request.Scripts {
		script, err := hostcatalog.Lookup(id)
		if err != nil {
			return nil, errors.New("unsupported host operation script")
		}
		digest, err := bundle.PayloadSHA256("scripts/" + id + ".js")
		if err != nil || digest != script.SHA256() {
			return nil, errors.New("installed script differs from compiled catalog")
		}
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, errors.New("host claim identity generation failed")
	}
	request.Scripts = append([]string(nil), request.Scripts...)
	request.ExpiresAt = request.ExpiresAt.UTC()
	document := record{Schema: "HostOperationClaimV1", Request: request, Nonce: hex.EncodeToString(nonce), CreatedAt: now.UTC()}
	if admission != nil {
		document.Admission = admission.evidenceJSON()
	}
	data, err := json.Marshal(document)
	if err != nil {
		return nil, errors.New("host claim encoding failed")
	}
	if ctx.Err() != nil {
		return nil, errors.New("host claim interrupted before creation")
	}
	if verifyHostIdentity(ctx, client, request) != nil {
		return nil, errHostIdentity
	}
	if admission != nil && !admission.matches(request, walltime.Now()) {
		return nil, errAdmission
	}
	file, err := root.OpenFile(claimName, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, errors.New("host operation already blocked or claim unavailable")
	}
	keep := false
	defer func() {
		if !keep {
			_ = file.Close()
		}
	}()
	n, err := file.Write(data)
	if err != nil || n != len(data) {
		return nil, errors.New("host claim incomplete; preserve blocked state")
	}
	if err := file.Sync(); err != nil {
		return nil, errors.New("host claim durability unknown; preserve blocked state")
	}
	if err := syncRoot(root); err != nil {
		return nil, err
	}
	identity, err := file.Stat()
	if err != nil {
		return nil, errors.New("host claim identity unavailable; preserve blocked state")
	}
	claim := &Claim{root: root, file: file, info: identity, data: data, record: document, bundle: bundle, key: append([]byte(nil), trustedKey...), metadata: client}
	if admission != nil {
		claim.controller = &controllerOwnership{key: bytes.Clone(admission.key), origin: admission.admission.OwnershipSHA256, continuousFrom: admission.admission.ObservedAt, observedAt: admission.admission.ObservedAt, until: admission.admission.ValidUntil}
	}
	if err := claim.check(ctx, now); err != nil {
		return nil, err
	}
	keep = true
	return claim, nil
}
func validRequest(r Request, now time.Time) bool {
	if r.EscrowControllerKeySHA256 != "" && !hashPattern.MatchString(r.EscrowControllerKeySHA256) {
		return false
	}
	if r.PBMControllerKeySHA256 != "" && !hashPattern.MatchString(r.PBMControllerKeySHA256) {
		return false
	}
	number, parseErr := strconv.ParseUint(r.InstanceID, 10, 64)
	if parseErr != nil || number == 0 || !hostvolume.ValidUUID(r.FilesystemUUID) || !devicePattern.MatchString(r.BootDevice) || !devicePattern.MatchString(r.DataDevice) || r.BootDevice == r.DataDevice {
		return false
	}
	if !replicaPattern.MatchString(r.ReplicaSet) || len(r.MemberDNS) > 253 || !memberPattern.MatchString(r.MemberDNS) || !strings.ContainsAny(r.MemberDNS, "abcdefghijklmnopqrstuvwxyz") {
		return false
	}
	if now.IsZero() || r.ExpiresAt.Nanosecond() != 0 || !operationPattern.MatchString(r.OperationID) || !projectPattern.MatchString(r.Project) || !zonePattern.MatchString(r.Zone) || !instancePattern.MatchString(r.InstanceID) || !hashPattern.MatchString(r.ManifestSHA256) || !hashPattern.MatchString(r.PlanSHA256) || !hashPattern.MatchString(r.BundleSHA256) || !hashPattern.MatchString(r.CASHA256) || !hashPattern.MatchString(r.EngineSHA256) || !r.ExpiresAt.After(now) || r.ExpiresAt.Sub(now) > hostsession.MaxDuration || len(r.Scripts) < 1 || len(r.Scripts) > 3 {
		return false
	}
	seen := make(map[string]bool)
	for _, id := range r.Scripts {
		if seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}
func (c *Claim) check(ctx context.Context, now time.Time) error {
	if c == nil || ctx == nil || ctx.Err() != nil || c.file == nil || now.Before(c.record.CreatedAt) || !now.Before(c.record.Request.ExpiresAt) {
		return errors.New("host claim is closed, interrupted or expired")
	}
	if len(c.record.Admission) != 0 && !c.controllerAllows(now) {
		return errControllerOwnership
	}
	if c.nativeKernelChecked {
		started := time.Now()
		_, err := CheckMongoKernel(ctx)
		phaseSince(ctx, "claim-kernel", started)
		if err != nil {
			return err
		}
	}
	started := time.Now()
	err := c.checkOwnership(ctx)
	phaseSince(ctx, "claim-ownership", started)
	if err != nil {
		return err
	}
	target, err := c.root.Readlink("bin")
	if err != nil || target != ".release-"+c.bundle.Digest() {
		return errors.New("host activation changed")
	}
	// A claim is a durable fence, not a cached assertion of host identity.
	// Recheck the fixed metadata endpoint before every subsequent mutation gate.
	// Receipt preservation uses checkOwnership instead: identity drift must not
	// erase evidence of an action that was already dispatched.
	identityCtx, cancel := context.WithDeadline(ctx, c.record.Request.ExpiresAt)
	defer cancel()
	started = time.Now()
	err = verifyHostIdentity(identityCtx, c.metadata, c.record.Request)
	phaseSince(ctx, "claim-identity", started)
	if err != nil {
		return errHostIdentity
	}
	if len(c.record.Admission) != 0 && !c.controllerAllows(walltime.Now()) {
		return errControllerOwnership
	}
	return c.checkOwnership(identityCtx)
}

// Close releases only this process's descriptor. The durable fence deliberately
// remains, including after cancellation. There is no time-based takeover or
// generic unlock operation. Verified provider quiescence is required for release.
func (c *Claim) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.file == nil {
		return nil
	}
	err := c.file.Close()
	c.file = nil
	return err
}
func (c *Claim) Digest() string {
	if c == nil {
		return ""
	}
	sum := sha256.Sum256(c.data)
	return hex.EncodeToString(sum[:])
}
func syncRoot(root *os.Root) error {
	dir, err := root.Open(".")
	if err != nil {
		return errors.New("host operation directory unavailable")
	}
	defer func() { _ = dir.Close() }()
	if err := dir.Sync(); err != nil {
		return errors.New("host operation directory durability unknown")
	}
	return nil
}

func (c *Claim) checkOwnership(ctx context.Context) error {
	if c == nil || ctx == nil || ctx.Err() != nil || c.file == nil || !hostfs.RootOwnedByCurrentUser(c.root) || !hostfs.OwnedByCurrentUser(c.file) {
		return errors.New("host claim is closed or interrupted")
	}
	current, err := c.root.Lstat(claimName)
	if err != nil || !current.Mode().IsRegular() || current.Mode().Perm() != 0600 || current.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || !os.SameFile(c.info, current) || current.Size() != int64(len(c.data)) {
		return errors.New("host claim identity changed")
	}
	opened, err := c.root.Open(claimName)
	if err != nil {
		return errors.New("host claim unavailable")
	}
	defer func() { _ = opened.Close() }()
	identity, err := opened.Stat()
	if err != nil || !os.SameFile(c.info, identity) {
		return errors.New("host claim identity changed")
	}
	data, err := io.ReadAll(io.LimitReader(opened, int64(len(c.data))+1))
	if err != nil || !bytes.Equal(data, c.data) {
		return errors.New("host claim contents changed")
	}
	return nil
}
