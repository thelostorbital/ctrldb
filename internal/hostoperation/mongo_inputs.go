// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"runtime"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

var errMongoInputs = errors.New("MongoDB inputs unavailable, unapproved or changed; preserve host claim")

// MongoMaterials are host-generated secret material. Only the CA certificate
// and leaf certificate fingerprint may appear in operation evidence.
type MongoMaterials struct {
	CA                    []byte
	ServerPEM, ReplicaKey host.Secret
}

// StagedMongoInputs pins configuration and TLS files only. It does not create a
// data directory, open a database port or authorize container creation.
type StagedMongoInputs struct {
	inputs      *StagedInputs
	engine      host.EngineFiles
	address     netip.Addr
	certificate string
	record      []byte
	identity    os.FileInfo
}

func (c *Claim) StageMongoInputs(ctx context.Context, engine host.EngineFiles, address netip.Addr, materials MongoMaterials, now time.Time) (*StagedMongoInputs, error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 || c == nil || c.root == nil || c.root.Name() != engine.StackDirectory() {
		return nil, errMongoInputs
	}
	return c.stageMongoInputs(ctx, engine, address, materials, now, 10001, 10001)
}

func (c *Claim) stageMongoInputs(ctx context.Context, engine host.EngineFiles, address netip.Addr, materials MongoMaterials, now time.Time, uid, gid int) (*StagedMongoInputs, error) {
	if c == nil || ctx == nil {
		return nil, errMongoInputs
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.check(ctx, now) != nil || c.active != "" || engine.SHA256() == "" || engine.SHA256() != c.record.Request.EngineSHA256 {
		return nil, errMongoInputs
	}
	ctx, cancel := context.WithDeadline(ctx, c.record.Request.ExpiresAt)
	defer cancel()
	if verifyMongoNetwork(ctx, c.metadata, c.record.Request, address) != nil {
		return nil, errMongoInputs
	}
	layout, err := hostlayout.New(engine.StackDirectory(), engine.DataMount())
	if err != nil {
		return nil, errMongoInputs
	}
	files, certificate, err := c.mongoMaterialFiles(layout, address, materials, now)
	if err != nil {
		return nil, errMongoInputs
	}
	defer func() {
		for _, data := range files {
			clear(data)
		}
	}()
	names := []string{"config/mongod.json", "tls/mongod/ca.pem", "tls/mongod/mongod.pem", "secrets/mongod-keyfile"}
	digest := sha256.Sum256(files[names[0]])
	record := struct {
		Schema            string    `json:"schema"`
		ClaimSHA256       string    `json:"claimSHA256"`
		EngineSHA256      string    `json:"engineSHA256"`
		ConfigSHA256      string    `json:"configSHA256"`
		CASHA256          string    `json:"caSHA256"`
		CertificateSHA256 string    `json:"certificateSHA256"`
		PrivateIP         string    `json:"privateIP"`
		MemberDNS         string    `json:"memberDNS"`
		Files             []string  `json:"files"`
		CreatedAt         time.Time `json:"createdAt"`
	}{"HostMongoInputsV1", c.Digest(), engine.SHA256(), hex.EncodeToString(digest[:]), c.record.Request.CASHA256, certificate, address.String(), c.record.Request.MemberDNS, names, now.UTC()}
	if c.check(ctx, now) != nil || writeStageRecord(c.root, "mongo.inputs.intent.json", record) != nil {
		return nil, errMongoInputs
	}
	staged := &StagedInputs{claim: c, closed: new(bool)}
	result := &StagedMongoInputs{inputs: staged, engine: engine, address: address, certificate: certificate}
	good := false
	defer func() {
		if !good {
			staged.closeLocked()
		}
	}()
	for _, dir := range []string{"config", "tls", "secrets"} {
		if c.check(ctx, walltime.Now()) != nil || staged.directory(dir, false) != nil {
			return nil, errMongoInputs
		}
	}
	// The directory itself is bind-mounted. Its non-root owner must be able to
	// traverse it, while the outer host-only tls directory stays root-only.
	if c.check(ctx, walltime.Now()) != nil || staged.directory("tls/mongod", false) != nil {
		return nil, errMongoInputs
	}
	for _, name := range names {
		if c.check(ctx, walltime.Now()) != nil || staged.write(name, files[name], uid, gid) != nil {
			return nil, errMongoInputs
		}
	}
	if staged.sealMongoTLSDirectory(ctx, walltime.Now(), uid, gid) != nil {
		return nil, errMongoInputs
	}
	for _, dir := range staged.directories {
		if dir.file.Sync() != nil {
			return nil, errMongoInputs
		}
	}
	if syncRoot(c.root) != nil || result.verifyLocked(ctx, walltime.Now(), false) != nil || writeStageRecord(c.root, "mongo.inputs.result.json", record) != nil {
		return nil, errMongoInputs
	}
	result.record, err = json.Marshal(record)
	if err != nil {
		return nil, errMongoInputs
	}
	result.identity, err = c.root.Lstat("mongo.inputs.result.json")
	if err != nil || result.verifyLocked(ctx, walltime.Now(), true) != nil {
		return nil, errMongoInputs
	}
	good = true
	return result, nil
}

func (s *StagedMongoInputs) Verify(ctx context.Context, now time.Time) error {
	if s == nil || s.inputs == nil || s.inputs.claim == nil {
		return errMongoInputs
	}
	c := s.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	return s.verifyLocked(ctx, now, true)
}
func (s *StagedMongoInputs) verifyLocked(ctx context.Context, now time.Time, record bool) error {
	c := s.inputs.claim
	if s.engine.SHA256() != c.record.Request.EngineSHA256 || s.inputs.verifyLocked(ctx, now) != nil || verifyMongoNetwork(ctx, c.metadata, c.record.Request, s.address) != nil {
		return errMongoInputs
	}
	if record && verifyEngineRecord(c.root, "mongo.inputs.result.json", s.record, s.identity) != nil {
		return errMongoInputs
	}
	return nil
}
func (s *StagedMongoInputs) Close() {
	if s != nil && s.inputs != nil {
		s.inputs.Close()
	}
}

// Seal only the directory created and held by this staging operation, after
// writing its contents. Interrupted staging never returns service authority.
func (s *StagedInputs) sealMongoTLSDirectory(ctx context.Context, now time.Time, uid, gid int) error {
	if s.verifyLocked(ctx, now) != nil {
		return errMongoInputs
	}
	for i := range s.directories {
		dir := &s.directories[i]
		if dir.name != "tls/mongod" {
			continue
		}
		if dir.mode != 0700 || dir.file.Chown(uid, gid) != nil || dir.file.Chmod(0500) != nil || dir.file.Sync() != nil {
			return errMongoInputs
		}
		dir.uid, dir.gid, dir.mode = uint32(uid), uint32(gid), 0500
		return s.verifyLocked(ctx, now)
	}
	return errMongoInputs
}
