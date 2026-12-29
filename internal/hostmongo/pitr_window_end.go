// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// PITRWindowChunk is the exact indexed chunk reaching the furthest end in a
// contiguous window. When overlapping chunks share that end, the first in the
// canonical start/end/id ordering is selected. No object bytes are read here.
type PITRWindowChunk struct {
	MetadataID     string    `json:"metadataId"`
	MetadataSHA256 string    `json:"metadataSHA256"`
	File           string    `json:"file"`
	Start          Timestamp `json:"start"`
	End            Timestamp `json:"end"`
	Size           int64     `json:"size"`
}

// PITRWindowEnd obtains the chunk and window digest from the same two complete,
// count-checked index reads. Empty windows have a zero Chunk and cannot be used
// as finalized-chunk evidence. This type is metadata, never mutation authority.
type PITRWindowEnd struct {
	Window PITRWindow      `json:"window"`
	Chunk  PITRWindowChunk `json:"chunk"`
}

func (p PITRWindowEnd) SHA256() string {
	raw, err := json.Marshal(p)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// MatchesBackup checks shape, original backup and freshness. The caller must
// independently authenticate this host report before relying on index custody.
func (p PITRWindowEnd) MatchesBackup(original BackupSnapshot, replica string, now time.Time) bool {
	w, c := p.Window, p.Chunk
	id, err := bson.ObjectIDFromHex(c.MetadataID)
	digest, digestErr := hex.DecodeString(c.MetadataSHA256)
	return w.MatchesBackup(original, replica, now) && w.Chunks > 0 && err == nil && !id.IsZero() && id.Hex() == c.MetadataID &&
		digestErr == nil && len(digest) == 32 && hex.EncodeToString(digest) == c.MetadataSHA256 && c.Start.Seconds > 0 &&
		c.End == w.End && c.End.after(c.Start) && c.End.after(original.LastWrite) && c.Size > 0 && c.Size <= w.Bytes &&
		c.File == pitrChunkFile(replica, c.Start, c.End)
}

// ObservePBMPITRWindowEnd performs the same native read sequence as the window
// observer while retaining the selected chunk's identity from that exact index.
func ObservePBMPITRWindowEnd(ctx context.Context, id Identity, ca []byte, password host.Secret, desired host.PBMStorageConfiguration, backup BackupIdentity) (out PITRWindowEnd, err error) {
	if ctx == nil || ctx.Err() != nil || !backup.valid() {
		return out, errBackupObservation
	}
	if _, err := expectedPBMStorage(desired); err != nil {
		return out, errBackupObservation
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return out, errBackupObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return out, errBackupObservation
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			out, err = PITRWindowEnd{}, errBackupObservation
		}
	}()
	return observePBMPITRWindowEndFrom(ctx, id, id.MemberDNS+":27017", desired, backup, func(ctx context.Context, c bson.D) (bson.Raw, error) {
		return pbmCommand(ctx, client.Database("admin"), c)
	})
}
