// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path"
	"runtime"
	"sort"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostcatalog"
	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostinstall"
)

// Materials are handed directly to the secure sink. Never serialize them into
// plans or operation records. Only the public CA hash is persisted.
type Materials struct {
	CA                        []byte
	RootPassword, PBMPassword host.Secret
}

type stagedFile struct {
	name     string
	file     *os.File
	identity os.FileInfo
	digest   [32]byte
	size     int64
	uid, gid uint32
	mode     os.FileMode
}

// StagedInputs pins the exact created files. Close drops descriptors only; it
// deliberately preserves files and the durable fence for investigation. Input
// cleanup requires the enclosing executor to prove container cessation first.
type StagedInputs struct {
	jobInputs   bool
	claim       *Claim
	files       []stagedFile
	directories []stagedFile
	closed      *bool
}

// StageInputs is the production boundary: only the supported root Linux host
// can set private files to the fixed non-root container identity. The caller
// must already have proven the host and stack-directory ownership.
func (c *Claim) StageInputs(ctx context.Context, materials Materials, now time.Time) (*StagedInputs, error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return nil, errors.New("host input staging requires root on supported Linux amd64")
	}
	return c.stageInputs(ctx, materials, now, 10001, 10001)
}

// The owner arguments are private so tests can exercise real filesystem writes
// under the test user's identity without adding a production owner override.
func (c *Claim) stageInputs(ctx context.Context, m Materials, now time.Time, uid, gid int) (*StagedInputs, error) {
	if c == nil {
		return nil, errors.New("missing host claim")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.check(ctx, now); err != nil {
		return nil, err
	}
	if c.active != "" {
		return nil, errors.New("cannot stage inputs after a step was attempted")
	}
	ctx, cancel := context.WithTimeout(ctx, c.record.Request.ExpiresAt.Sub(now))
	defer cancel()
	bundle, err := hostinstall.Inspect(ctx, c.root, c.key)
	if err != nil || bundle.Digest() != c.bundle.Digest() {
		return nil, errors.New("host release changed before staging")
	}
	material, err := c.materialFiles(m, now)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, data := range material {
			clear(data)
		}
	}()
	operation := path.Join("operations", c.record.Request.OperationID)
	names := make([]string, 0, len(material))
	for name := range material {
		names = append(names, name)
	}
	sort.Strings(names)
	intent := struct {
		Schema      string    `json:"schema"`
		ClaimSHA256 string    `json:"claimSHA256"`
		CASHA256    string    `json:"caSHA256"`
		Directory   string    `json:"directory"`
		Files       []string  `json:"files"`
		UID         int       `json:"uid"`
		GID         int       `json:"gid"`
		CreatedAt   time.Time `json:"createdAt"`
	}{"HostInputsIntentV1", c.Digest(), c.record.Request.CASHA256, operation, names, uid, gid, now.UTC()}
	if err := c.check(ctx, now); err != nil {
		return nil, err
	}
	if err := writeStageRecord(c.root, "operation-"+c.record.Request.OperationID+".inputs.intent.json", intent); err != nil {
		return nil, err
	}
	staged := &StagedInputs{claim: c, closed: new(bool)}
	complete := false
	defer func() {
		if !complete {
			staged.closeLocked()
		}
	}()
	if err := staged.directory("operations", true); err != nil {
		return nil, err
	}
	for _, dir := range []string{operation, path.Join(operation, "input"), path.Join(operation, "secrets")} {
		if err := c.check(ctx, now); err != nil {
			return nil, err
		}
		if err := staged.directory(dir, false); err != nil {
			return nil, err
		}
	}
	for _, name := range names {
		if err := c.check(ctx, now); err != nil {
			return nil, err
		}
		if err := staged.write(path.Join(operation, name), material[name], uid, gid); err != nil {
			return nil, err
		}
	}
	for _, dir := range staged.directories {
		if err := dir.file.Sync(); err != nil {
			return nil, errors.New("host input directory durability unknown")
		}
	}
	if err := syncRoot(c.root); err != nil {
		return nil, err
	}
	if err := staged.verifyLocked(ctx, now); err != nil {
		return nil, err
	}
	receipt := struct {
		Schema      string    `json:"schema"`
		ClaimSHA256 string    `json:"claimSHA256"`
		Directory   string    `json:"directory"`
		Files       []string  `json:"files"`
		CompletedAt time.Time `json:"completedAt"`
	}{"HostInputsReceiptV1", c.Digest(), operation, names, now.UTC()}
	if err := writeStageRecord(c.root, "operation-"+c.record.Request.OperationID+".inputs.result.json", receipt); err != nil {
		return nil, err
	}
	staged.jobInputs = true
	complete = true
	return staged, nil
}

func (c *Claim) materialFiles(m Materials, now time.Time) (map[string][]byte, error) {
	if len(m.CA) == 0 || len(m.CA) > 16<<10 {
		return nil, errors.New("invalid host CA input")
	}
	ca := append([]byte(nil), m.CA...)
	sum := sha256.Sum256(ca)
	block, rest := pem.Decode(ca)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(rest) != 0 || hex.EncodeToString(sum[:]) != c.record.Request.CASHA256 || !bytes.Equal(pem.EncodeToMemory(block), ca) {
		return nil, errors.New("host CA differs from approved certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) || cert.CheckSignatureFrom(cert) != nil {
		return nil, errors.New("host CA is not a current self-signed authority")
	}
	files := map[string][]byte{"input/ca.pem": ca}
	valid := false
	defer func() {
		if !valid {
			for _, data := range files {
				clear(data)
			}
		}
	}()
	required := map[string]bool{}
	for _, id := range c.record.Request.Scripts {
		script, err := hostcatalog.Lookup(id)
		if err != nil {
			return nil, errors.New("unsupported staged script")
		}
		files["input/"+id+".js"] = script.Bytes()
		for _, name := range script.SecretNames() {
			required[name] = true
		}
	}
	for name, secret := range map[string]host.Secret{"MDB_ROOT_PASSWORD": m.RootPassword, "MDB_PBM_PASSWORD": m.PBMPassword} {
		value := secret.CopyBytes()
		if !required[name] {
			if len(value) != 0 {
				clear(value)
				return nil, errors.New("unexpected host credential")
			}
			continue
		}
		if len(value) != 43 {
			clear(value)
			return nil, errors.New("missing or invalid host credential")
		}
		for _, b := range value {
			validByte := b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-'
			if !validByte {
				clear(value)
				return nil, errors.New("invalid host credential encoding")
			}
		}
		file := "root-password"
		if name == "MDB_PBM_PASSWORD" {
			file = "pbm-password"
		}
		files["secrets/"+file] = value
	}
	valid = true
	return files, nil
}

func (s *StagedInputs) directory(name string, shared bool) error {
	return s.directoryWithOwner(name, shared, os.Geteuid(), os.Getegid(), 0700)
}

// Only new directories may be assigned a container owner. A shared existing
// directory must already match exactly; it is never chmodded or chowned.
func (s *StagedInputs) directoryWithOwner(name string, shared bool, uid, gid int, mode os.FileMode) error {
	if mode != 0700 && mode != 0500 {
		return errors.New("unsupported host input directory mode")
	}
	err := s.claim.root.Mkdir(name, 0700)
	created := err == nil
	if err != nil && (!shared || !errors.Is(err, os.ErrExist)) {
		return errors.New("host input directory exists or cannot be created; preserve blocked state")
	}
	info, err := s.claim.root.Lstat(name)
	if err != nil || !info.IsDir() || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errors.New("unsafe host input directory")
	}
	file, err := s.claim.root.Open(name)
	if err != nil {
		return errors.New("host input directory unavailable")
	}
	keep := false
	defer func() {
		if !keep {
			_ = file.Close()
		}
	}()
	actual, err := file.Stat()
	beforeUID, beforeGID, ownerErr := hostfs.Owner(file)
	if err != nil || ownerErr != nil || !os.SameFile(info, actual) {
		return errors.New("host input directory changed")
	}
	if created {
		if beforeUID != uint32(os.Geteuid()) || beforeGID != uint32(os.Getegid()) || actual.Mode().Perm() != 0700 || file.Chown(uid, gid) != nil || file.Chmod(mode) != nil || file.Sync() != nil {
			return errors.New("host input directory ownership assignment failed")
		}
	}
	actual, err = file.Stat()
	actualUID, actualGID, ownerErr := hostfs.Owner(file)
	if err != nil || ownerErr != nil || !os.SameFile(info, actual) || actualUID != uint32(uid) || actualGID != uint32(gid) || actual.Mode().Perm() != mode || actual.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errors.New("host input directory owner or mode differs")
	}
	s.directories = append(s.directories, stagedFile{name: name, file: file, identity: actual, uid: actualUID, gid: actualGID, mode: mode})
	keep = true
	return nil
}

func (s *StagedInputs) write(name string, data []byte, uid, gid int) error {
	file, err := s.claim.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return errors.New("host input exists or cannot be created")
	}
	keep := false
	defer func() {
		if !keep {
			_ = file.Close()
		}
	}()
	n, err := file.Write(data)
	if err != nil || n != len(data) {
		return errors.New("host input write incomplete")
	}
	if err := file.Chown(uid, gid); err != nil {
		return errors.New("host input owner assignment failed")
	}
	if err := file.Chmod(0400); err != nil {
		return errors.New("host input protection failed")
	}
	if err := file.Sync(); err != nil {
		return errors.New("host input durability unknown")
	}
	info, err := file.Stat()
	actualUID, actualGID, ownerErr := hostfs.Owner(file)
	if err != nil || ownerErr != nil || actualUID != uint32(uid) || actualGID != uint32(gid) {
		return errors.New("host input identity unavailable")
	}
	s.files = append(s.files, stagedFile{name: name, file: file, identity: info, digest: sha256.Sum256(data), size: int64(len(data)), uid: actualUID, gid: actualGID})
	keep = true
	return nil
}

func writeStageRecord(root *os.Root, name string, record any) error {
	data, err := json.Marshal(record)
	if err != nil {
		return errors.New("host input record encoding failed")
	}
	file, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("host inputs already attempted or record unavailable")
	}
	defer func() { _ = file.Close() }()
	n, err := file.Write(data)
	if err != nil || n != len(data) {
		return errors.New("host input record incomplete")
	}
	if err := file.Sync(); err != nil {
		return errors.New("host input record durability unknown")
	}
	return syncRoot(root)
}

// Verify rereads the created files from the trusted root and compares pinned
// inodes, modes, lengths and content. It grants no container mutation authority.
func (s *StagedInputs) Verify(ctx context.Context, now time.Time) error {
	if s == nil || s.claim == nil {
		return errors.New("missing staged host inputs")
	}
	s.claim.mu.Lock()
	defer s.claim.mu.Unlock()
	return s.verifyLocked(ctx, now)
}

func (s *StagedInputs) verifyLocked(ctx context.Context, now time.Time) error {
	if s.closed == nil || *s.closed {
		return errors.New("staged host inputs closed")
	}
	if err := s.claim.check(ctx, now); err != nil {
		return err
	}
	defer phaseSince(ctx, "inputs-files", time.Now())
	for _, dir := range s.directories {
		info, err := s.claim.root.Lstat(dir.name)
		uid, gid, ownerErr := hostfs.Owner(dir.file)
		if err != nil || ownerErr != nil || uid != dir.uid || gid != dir.gid || !info.IsDir() || info.Mode().Perm() != dir.mode || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || !os.SameFile(dir.identity, info) {
			return errors.New("host input directory identity changed")
		}
	}
	for _, item := range s.files {
		if ctx.Err() != nil {
			return errors.New("host input verification interrupted")
		}
		info, err := s.claim.root.Lstat(item.name)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0400 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || info.Size() != item.size || !os.SameFile(item.identity, info) {
			return errors.New("host input identity or protection changed")
		}
		file, err := s.claim.root.Open(item.name)
		if err != nil {
			return errors.New("host input unavailable")
		}
		opened, statErr := file.Stat()
		uid, gid, ownerErr := hostfs.Owner(file)
		if statErr != nil || ownerErr != nil || uid != item.uid || gid != item.gid || !os.SameFile(item.identity, opened) {
			_ = file.Close()
			return errors.New("host input owner or identity changed")
		}
		data, readErr := io.ReadAll(io.LimitReader(file, item.size+1))
		uid, gid, ownerErr = hostfs.Owner(file)
		closeErr := file.Close()
		sum := sha256.Sum256(data)
		clear(data)
		if ownerErr != nil || uid != item.uid || gid != item.gid || readErr != nil || closeErr != nil || sum != item.digest {
			return errors.New("host input contents changed")
		}
	}
	return nil
}

func (s *StagedInputs) Close() {
	if s == nil || s.claim == nil {
		return
	}
	s.claim.mu.Lock()
	defer s.claim.mu.Unlock()
	s.closeLocked()
}
func (s *StagedInputs) closeLocked() {
	if s.closed == nil || *s.closed {
		return
	}
	*s.closed = true
	for _, item := range s.files {
		_ = item.file.Close()
	}
	for _, item := range s.directories {
		_ = item.file.Close()
	}
}
