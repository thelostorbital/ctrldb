// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"runtime"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

var errPBMInputs = errors.New("PBM inputs unavailable, unapproved or changed; preserve host claim")

// StagedPBMInputs owns only newly created private configuration and CA files.
// It grants no service-start authority and never releases the enclosing claim.
type StagedPBMInputs struct {
	inputs, jobs *StagedInputs
	mongo        *StagedMongoInputs
	record       []byte
	identity     os.FileInfo
	password     host.Secret
}

// StagePBMInputs binds the agent credential to the exact password staged for
// user initialization. It must run before engine startup, on the same claim
// and Mongo staging. No caller-provided paths or connection strings are used.
func (s *StagedInputs) StagePBMInputs(ctx context.Context, mongo *StagedMongoInputs, password host.Secret, now time.Time) (*StagedPBMInputs, error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 || s == nil || s.claim == nil || s.claim.root == nil || mongo == nil || s.claim.root.Name() != mongo.engine.StackDirectory() {
		return nil, errPBMInputs
	}
	return s.stagePBMInputs(ctx, mongo, password, now, 10001, 10001)
}

func (s *StagedInputs) stagePBMInputs(ctx context.Context, mongo *StagedMongoInputs, password host.Secret, now time.Time, uid, gid int) (*StagedPBMInputs, error) {
	if ctx == nil || s == nil || s.claim == nil || !s.jobInputs || mongo == nil || mongo.inputs == nil || mongo.inputs.claim != s.claim {
		return nil, errPBMInputs
	}
	c := s.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != "" || s.verifyLocked(ctx, now) != nil || mongo.verifyLocked(ctx, now, true) != nil {
		return nil, errPBMInputs
	}
	ctx, cancel := context.WithDeadline(ctx, c.record.Request.ExpiresAt)
	defer cancel()
	value := password.CopyBytes()
	defer clear(value)
	matched := false
	for _, file := range s.files {
		if file.name == path.Join("operations", c.record.Request.OperationID, "secrets/pbm-password") && file.size == int64(len(value)) && file.digest == sha256.Sum256(value) {
			matched = true
		}
	}
	if !matched {
		return nil, errPBMInputs
	}
	config, err := host.NewPBMAgentConfig(c.record.Request.ReplicaSet, password)
	if err != nil {
		return nil, errPBMInputs
	}
	data := config.CopyBytes()
	defer clear(data)
	ca, err := readPBMCA(c.root)
	defer clear(ca)
	digest := sha256.Sum256(ca)
	if err != nil || len(ca) == 0 || len(ca) > 16<<10 || hex.EncodeToString(digest[:]) != c.record.Request.CASHA256 || mongo.verifyLocked(ctx, walltime.Now(), true) != nil {
		return nil, errPBMInputs
	}
	record := struct {
		Schema      string    `json:"schema"`
		ClaimSHA256 string    `json:"claimSHA256"`
		CASHA256    string    `json:"caSHA256"`
		Files       []string  `json:"files"`
		CreatedAt   time.Time `json:"createdAt"`
	}{"HostPBMInputsV1", c.Digest(), c.record.Request.CASHA256, []string{"secrets/pbm-agent.yaml", "tls/pbm/ca.pem"}, now.UTC()}
	if c.check(ctx, walltime.Now()) != nil || writeStageRecord(c.root, "pbm.inputs.intent.json", record) != nil {
		return nil, errPBMInputs
	}
	staged := &StagedInputs{claim: c, closed: new(bool)}
	result := &StagedPBMInputs{inputs: staged, jobs: s, mongo: mongo, password: password}
	complete := false
	defer func() {
		if !complete {
			staged.closeLocked()
		}
	}()
	for _, dir := range []string{"secrets", "tls"} {
		if c.check(ctx, walltime.Now()) != nil || staged.directory(dir, true) != nil {
			return nil, errPBMInputs
		}
	}
	if c.check(ctx, walltime.Now()) != nil || staged.directory("tls/pbm", false) != nil {
		return nil, errPBMInputs
	}
	materials := map[string][]byte{"secrets/pbm-agent.yaml": data, "tls/pbm/ca.pem": ca}
	for _, name := range record.Files {
		if c.check(ctx, walltime.Now()) != nil || staged.write(name, materials[name], uid, gid) != nil {
			return nil, errPBMInputs
		}
	}
	// Seal only the directory just created and still held by this operation.
	if staged.verifyLocked(ctx, walltime.Now()) != nil {
		return nil, errPBMInputs
	}
	dir := &staged.directories[len(staged.directories)-1]
	if dir.name != "tls/pbm" || dir.file.Chown(uid, gid) != nil || dir.file.Chmod(0500) != nil || dir.file.Sync() != nil {
		return nil, errPBMInputs
	}
	dir.uid, dir.gid, dir.mode = uint32(uid), uint32(gid), 0500
	for _, dir := range staged.directories {
		if dir.file.Sync() != nil {
			return nil, errPBMInputs
		}
	}
	if syncRoot(c.root) != nil || result.verifyLocked(ctx, walltime.Now(), false) != nil {
		return nil, errPBMInputs
	}
	result.record, result.identity, err = writeMongoServiceRecord(c.root, "pbm.inputs.result.json", record)
	if err != nil || result.verifyLocked(ctx, walltime.Now(), true) != nil {
		return nil, errPBMInputs
	}
	complete = true
	return result, nil
}

func readPBMCA(root *os.Root) ([]byte, error) {
	file, err := root.Open("tls/mongod/ca.pem")
	if err != nil {
		return nil, errPBMInputs
	}
	defer func() { _ = file.Close() }()
	return io.ReadAll(io.LimitReader(file, (16<<10)+1))
}

func (s *StagedPBMInputs) Verify(ctx context.Context, now time.Time) error {
	if ctx == nil || s == nil || s.inputs == nil || s.inputs.claim == nil {
		return errPBMInputs
	}
	c := s.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	return s.verifyLocked(ctx, now, true)
}

func (s *StagedPBMInputs) verifyLocked(ctx context.Context, now time.Time, record bool) error {
	if s.jobs == nil || s.mongo == nil || s.jobs.claim != s.inputs.claim || s.mongo.inputs == nil || s.mongo.inputs.claim != s.inputs.claim || s.inputs.verifyLocked(ctx, now) != nil || s.jobs.verifyLocked(ctx, now) != nil || s.mongo.verifyLocked(ctx, now, true) != nil {
		return errPBMInputs
	}
	if record && verifyEngineRecord(s.inputs.claim.root, "pbm.inputs.result.json", s.record, s.identity) != nil {
		return errPBMInputs
	}
	return nil
}

func (s *StagedPBMInputs) Close() {
	if s != nil && s.inputs != nil {
		s.inputs.Close()
	}
}
