// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"hash"
	"hash/crc32"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

type backupObjectReadTarget struct {
	account, project, bucket, object, generation string
	size                                         int64
	crc32c                                       string
	// decoded is a PBM chunk's recorded (pre-compression) length; zero for
	// objects that are not PBM oplog chunks.
	decoded int64
}

func (t backupObjectReadTarget) valid() bool {
	n, e := strconv.ParseInt(t.generation, 10, 64)
	crc, ce := base64.StdEncoding.DecodeString(t.crc32c)
	return accountPattern.MatchString(t.account) && runProjectPattern.MatchString(t.project) && storageBucketNamePattern.MatchString(t.bucket) && len(t.object) <= 1024 && path.Clean(t.object) == t.object && !strings.HasPrefix(t.object, "/") && t.object != "." && t.object != ".." && !strings.HasPrefix(t.object, "../") && validBackupObjectCharacters(t.object) && e == nil && n > 0 && strconv.FormatInt(n, 10) == t.generation && t.size > 0 && t.decoded >= 0 && ce == nil && len(crc) == 4 && base64.StdEncoding.EncodeToString(crc) == t.crc32c
}
func validBackupObjectCharacters(s string) bool {
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '/', c == '_', c == '-', c == '.':
		default:
			return false
		}
	}
	return s != ""
}

type backupObjectDigest struct {
	Bytes          int64
	CRC32C, SHA256 string
	Decoded        int64
}
type backupObjectHasher struct {
	remaining, count int64
	crc              hash.Hash32
	sha              hash.Hash
	cancel           context.CancelFunc
	failed           bool
}

func newBackupObjectHasher(size int64, cancel context.CancelFunc) *backupObjectHasher {
	return &backupObjectHasher{remaining: size, crc: crc32.New(crc32.MakeTable(crc32.Castagnoli)), sha: sha256.New(), cancel: cancel}
}
func (w *backupObjectHasher) Write(p []byte) (int, error) {
	if w.failed || int64(len(p)) > w.remaining {
		w.failed = true
		w.cancel()
		return 0, errBackupDeny
	}
	_, _ = w.crc.Write(p)
	_, _ = w.sha.Write(p)
	w.count += int64(len(p))
	w.remaining -= int64(len(p))
	return len(p), nil
}
func (w *backupObjectHasher) result(expected string) (backupObjectDigest, error) {
	crc := base64.StdEncoding.EncodeToString(w.crc.Sum(nil))
	if w.failed || w.remaining != 0 || crc != expected {
		return backupObjectDigest{}, errBackupDeny
	}
	return backupObjectDigest{Bytes: w.count, CRC32C: crc, SHA256: hex.EncodeToString(w.sha.Sum(nil))}, nil
}

// BackupPITRBytesObservation verifies the bytes of one exact current object
// generation. It does not prove PBM semantics, all recovery objects, DR or restore.
type BackupPITRBytesObservation struct {
	Metadata   BackupPITRObjectObservation
	SHA256     string
	Decoded    int64
	VerifiedAt time.Time
}

// VerifyBackupPITRBytes requires an explicit maximum download size for the stored
// object. The download is s2-decoded and its length must equal the bridge's PBM
// size. No bytes are written to disk, logs or the returned record. The caller
// must account for read costs; maxBytes is a data cap, not a monetary estimate
// or mutation authority.
//
// bindingAt is when the bridge report is judged fresh: the later of the bridge
// and its window report, which the caller has checked is current. During
// deployment the bridge is the earlier frame, so its age at the start of this
// read includes the host's interval between the two reports and the
// controller's delivery delay (live attempt 142: 32 s, refused before any read).
func (c *ReadClient) VerifyBackupPITRBytes(ctx context.Context, account string, r BackupDenyRequest, bucket control.BucketDescriptor, completed hostmongo.BackupSnapshot, bridge hostmongo.PITRBridge, bindingAt time.Time, maxBytes int64) (BackupPITRBytesObservation, error) {
	fail := func() (BackupPITRBytesObservation, error) { return BackupPITRBytesObservation{}, errBackupDeny }
	if c == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || maxBytes <= 0 || bridge.Size <= 0 || bindingAt.IsZero() || bindingAt.Location() != time.UTC {
		return fail()
	}
	started := c.clock().UTC()
	if bindingAt.After(started) {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	previous := started
	fresh := func() bool {
		now := c.clock().UTC()
		ok := ctx.Err() == nil && !now.Before(previous) && now.Before(started.Add(c.evidenceTTL))
		previous = now
		return ok
	}
	before, e := c.observeBackupPITRObject(ctx, account, r, bucket, completed, bridge, bindingAt)
	if e != nil || !fresh() || before.Size > maxBytes {
		return fail()
	}
	t := backupObjectReadTarget{account, r.Configuration.Project(), before.Bucket.Identity.Name, before.Object, before.Generation, before.Size, before.CRC32C, bridge.Size}
	digest, e := c.hashBackupObject(ctx, t, c.commandTimeout)
	if e != nil || !fresh() {
		return fail()
	}
	after, e := c.observeBackupPITRObject(ctx, account, r, bucket, completed, bridge, bindingAt)
	if e != nil {
		return fail()
	}
	after.ObservedAt = before.ObservedAt
	if before != after || !fresh() || digest.Bytes != before.Size || digest.CRC32C != before.CRC32C || digest.Decoded != bridge.Size {
		return fail()
	}
	return BackupPITRBytesObservation{before, digest.SHA256, digest.Decoded, previous}, nil
}
