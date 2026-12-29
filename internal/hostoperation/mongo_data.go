// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostvolume"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

var errMongoData = errors.New("MongoDB data directory unavailable or changed; preserve host claim")

// MongoData retains the newly created directory. Closing the handle never
// removes data or releases the claim. It is not container-start authority.
type MongoData struct{ state *mongoData }
type mongoData struct {
	inputs           *StagedMongoInputs
	volume           *hostvolume.Volume
	root             *os.Root
	mount, directory *os.File
	identity         os.FileInfo
	uid, gid         uint32
	record           []byte
	recordIdentity   os.FileInfo
	closed           bool
}

// CreateDataDirectory requires the original mounted-volume observation and
// completed MongoDB input staging, before any engine activation step begins.
func (s *StagedMongoInputs) CreateDataDirectory(ctx context.Context, volume *hostvolume.Volume) (*MongoData, error) {
	if s == nil || s.inputs == nil || s.inputs.claim == nil || ctx == nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 || volume == nil {
		return nil, errMongoData
	}
	c := s.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	ctx, cancel := context.WithDeadline(ctx, c.record.Request.ExpiresAt)
	defer cancel()
	receipt := volume.Receipt()
	if c.active != "" || s.verifyLocked(ctx, walltime.Now(), true) != nil || receipt.DeviceName != c.record.Request.DataDevice || receipt.FilesystemUUID != c.record.Request.FilesystemUUID || receipt.MountPoint != s.engine.DataMount() || volume.Revalidate(ctx) != nil {
		return nil, errMongoData
	}
	root, err := os.OpenRoot(receipt.MountPoint)
	if err != nil {
		return nil, errMongoData
	}
	state := &mongoData{inputs: s, volume: volume, root: root, uid: 10001, gid: 10001}
	result := &MongoData{state: state}
	good := false
	defer func() {
		if !good {
			state.closeLocked()
		}
	}()
	state.mount, err = root.Open(".")
	if err != nil || volume.VerifyDirectory(ctx, state.mount) != nil {
		return nil, errMongoData
	}
	record := struct {
		Schema       string             `json:"schema"`
		ClaimSHA256  string             `json:"claimSHA256"`
		EngineSHA256 string             `json:"engineSHA256"`
		Volume       hostvolume.Receipt `json:"volume"`
		Directory    string             `json:"directory"`
		CreatedAt    time.Time          `json:"createdAt"`
	}{"HostMongoDataV1", c.Digest(), s.engine.SHA256(), receipt, "mongod", walltime.Now()}
	if writeStageRecord(c.root, "mongo.data.intent.json", record) != nil || s.verifyLocked(ctx, walltime.Now(), true) != nil || volume.VerifyDirectory(ctx, state.mount) != nil {
		return nil, errMongoData
	}
	state.directory, state.identity, err = createMongoDirectory(root, state.uid, state.gid)
	if err != nil {
		return nil, errMongoData
	}
	if state.verifyLocked(ctx, true, false) != nil || writeStageRecord(c.root, "mongo.data.result.json", record) != nil {
		return nil, errMongoData
	}
	state.record, err = json.Marshal(record)
	if err != nil {
		return nil, errMongoData
	}
	state.recordIdentity, err = c.root.Lstat("mongo.data.result.json")
	if err != nil || state.verifyLocked(ctx, true, true) != nil {
		return nil, errMongoData
	}
	good = true
	return result, nil
}

// The parent descriptor must already be bound to the approved volume. mkdir is
// create-only: no existing directory, symlink or file is adopted or removed.
func createMongoDirectory(root *os.Root, uid, gid uint32) (*os.File, os.FileInfo, error) {
	if root == nil || root.Mkdir("mongod", 0700) != nil {
		return nil, nil, errMongoData
	}
	info, err := root.Lstat("mongod")
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, nil, errMongoData
	}
	file, err := root.Open("mongod")
	if err != nil {
		return nil, nil, errMongoData
	}
	good := false
	defer func() {
		if !good {
			_ = file.Close()
		}
	}()
	actual, err := file.Stat()
	if err != nil || !os.SameFile(info, actual) || !hostfs.OwnedByCurrentUser(file) || file.Chown(int(uid), int(gid)) != nil || file.Chmod(0700) != nil || file.Sync() != nil || syncRoot(root) != nil {
		return nil, nil, errMongoData
	}
	if verifyMongoDirectory(root, file, info, uid, gid, true) != nil {
		return nil, nil, errMongoData
	}
	good = true
	return file, info, nil
}
func verifyMongoDirectory(root *os.Root, file *os.File, identity os.FileInfo, uid, gid uint32, empty bool) error {
	if root == nil || file == nil || identity == nil {
		return errMongoData
	}
	info, err := root.Lstat("mongod")
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || !os.SameFile(info, identity) {
		return errMongoData
	}
	actual, err := file.Stat()
	owner, group, ownerErr := hostfs.Owner(file)
	if err != nil || ownerErr != nil || !os.SameFile(actual, identity) || owner != uid || group != gid {
		return errMongoData
	}
	if empty {
		current, err := root.Open("mongod")
		if err != nil {
			return errMongoData
		}
		defer func() { _ = current.Close() }()
		actual, err := current.Stat()
		if err != nil || !os.SameFile(actual, identity) {
			return errMongoData
		}
		entries, err := current.ReadDir(1)
		if len(entries) != 0 || err != io.EOF {
			return errMongoData
		}
	}
	return nil
}
func (s *mongoData) verifyLocked(ctx context.Context, empty, record bool) error {
	if s.closed || s.inputs.verifyLocked(ctx, walltime.Now(), true) != nil || s.volume.VerifyDirectory(ctx, s.mount) != nil || verifyMongoDirectory(s.root, s.directory, s.identity, s.uid, s.gid, empty) != nil || s.volume.VerifyDirectory(ctx, s.mount) != nil {
		return errMongoData
	}
	if record && verifyEngineRecord(s.inputs.inputs.claim.root, "mongo.data.result.json", s.record, s.recordIdentity) != nil {
		return errMongoData
	}
	return nil
}
func (s *MongoData) Close() {
	if s == nil || s.state == nil {
		return
	}
	c := s.state.inputs.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	s.state.closeLocked()
}
func (s *mongoData) closeLocked() {
	if s.closed {
		return
	}
	s.closed = true
	if s.directory != nil {
		_ = s.directory.Close()
	}
	if s.mount != nil {
		_ = s.mount.Close()
	}
	if s.root != nil {
		_ = s.root.Close()
	}
}
