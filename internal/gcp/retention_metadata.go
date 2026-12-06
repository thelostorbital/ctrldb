// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/retention"
)

type retentionPBMTime struct {
	T uint32
	I uint32
}

func (t retentionPBMTime) before(other retentionPBMTime) bool {
	return t.T < other.T || (t.T == other.T && t.I < other.I)
}

type retentionPBMCondition struct {
	Timestamp int64  `json:"timestamp"`
	Status    string `json:"status"`
	Error     string `json:"error,omitempty"`
}
type retentionPBMMember struct {
	PBMVersion   string                  `json:"pbm_version,omitempty"`
	MongoVersion string                  `json:"mongo_version,omitempty"`
	Name         string                  `json:"name"`
	Node         string                  `json:"node"`
	Status       string                  `json:"status"`
	Start        int64                   `json:"start_ts"`
	Completed    int64                   `json:"last_transition_ts"`
	First        retentionPBMTime        `json:"first_write_ts"`
	Last         retentionPBMTime        `json:"last_write_ts"`
	Size         int64                   `json:"size"`
	Uncompressed int64                   `json:"size_uncompressed"`
	BackupName   string                  `json:"backup_name,omitempty"`
	OplogName    string                  `json:"oplog_name,omitempty"`
	Error        string                  `json:"error,omitempty"`
	Conditions   []retentionPBMCondition `json:"conditions"`
	IsConfig     *bool                   `json:"iscs,omitempty"`
	ConfigShard  *bool                   `json:"configshard,omitempty"`
}

// Pinned to PBM v2.15.0 backup/types.go and storage/gcs/config.go. Unknown
// modes and fields are refused; credential material has no output field.
type retentionPBMMetadata struct {
	Type         string                  `json:"type"`
	OPID         string                  `json:"opid"`
	Name         string                  `json:"name"`
	SrcBackup    string                  `json:"src_backup,omitempty"`
	ShardRemap   map[string]string       `json:"shardRemap,omitempty"`
	Namespaces   []string                `json:"nss,omitempty"`
	Selective    bool                    `json:"sel_users_and_roles,omitempty"`
	Replsets     []retentionPBMMember    `json:"replsets"`
	Compression  string                  `json:"compression"`
	Size         int64                   `json:"size"`
	Uncompressed int64                   `json:"size_uncompressed"`
	MongoVersion string                  `json:"mongodb_version"`
	FCV          string                  `json:"fcv"`
	Start        int64                   `json:"start_ts"`
	Completed    int64                   `json:"last_transition_ts"`
	First        retentionPBMTime        `json:"first_write_ts"`
	Last         retentionPBMTime        `json:"last_write_ts"`
	Heartbeat    retentionPBMTime        `json:"hb"`
	Status       string                  `json:"status"`
	Conditions   []retentionPBMCondition `json:"conditions"`
	Nomination   []struct {
		RS    string   `json:"rs"`
		Nodes []string `json:"n"`
		Ack   string   `json:"ack"`
	} `json:"n"`
	Error      string `json:"error,omitempty"`
	PBMVersion string `json:"pbm_version"`
	Balancer   string `json:"balancer"`
	Store      struct {
		Name    string `json:"name,omitempty"`
		Profile bool   `json:"profile,omitempty"`
		Type    string `json:"type"`
		GCS     struct {
			Bucket       string   `json:"bucket"`
			Prefix       string   `json:"prefix"`
			ChunkSize    int64    `json:"chunkSize,omitempty"`
			MaxObjectGiB *float64 `json:"maxObjSizeGB,omitempty"`
			Retryer      *struct {
				BackoffInitial     int64   `json:"backoffInitial"`
				BackoffMax         int64   `json:"backoffMax"`
				BackoffMultiplier  float64 `json:"backoffMultiplier"`
				MaxAttempts        int     `json:"maxAttempts,omitempty"`
				ChunkRetryDeadline int64   `json:"chunkRetryDeadline,omitempty"`
			} `json:"retryer,omitempty"`
		} `json:"gcs"`
	} `json:"store"`
}

func retentionMetadataKeys(raw []byte) bool {
	allowed := strings.Fields("type opid name src_backup shardRemap nss sel_users_and_roles replsets compression size size_uncompressed mongodb_version mongo_version fcv start_ts last_transition_ts first_write_ts last_write_ts hb status conditions n error pbm_version balancer rs ack store profile gcs bucket prefix chunkSize maxObjSizeGB retryer backoffInitial backoffMax backoffMultiplier maxAttempts chunkRetryDeadline node backup_name oplog_name iscs configshard timestamp T I")
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return false
	}
	var walk func(any) bool
	walk = func(v any) bool {
		switch x := v.(type) {
		case map[string]any:
			for k, nested := range x {
				if !slices.Contains(allowed, k) || !walk(nested) {
					return false
				}
			}
		case []any:
			for _, nested := range x {
				if !walk(nested) {
					return false
				}
			}
		}
		return true
	}
	return walk(value)
}

func parseRetentionMetadata(raw []byte, o retentionObject, bucket, prefix, replica, member string, now time.Time) (retention.Backup, error) {
	fail := func() (retention.Backup, error) { return retention.Backup{}, errRetention }
	size, err := strconv.ParseInt(o.Size, 10, 64)
	crc, crcErr := base64.StdEncoding.DecodeString(o.CRC32C)
	var m retentionPBMMetadata
	if err != nil || size <= 0 || size > 1<<20 || int64(len(raw)) != size || crcErr != nil || len(crc) != 4 || binary.BigEndian.Uint32(crc) != crc32.Checksum(raw, crc32.MakeTable(crc32.Castagnoli)) || !o.live() || decodeVersionJSON(raw, &m) != nil || !retentionMetadataKeys(raw) {
		return fail()
	}
	match := restoreMetadataName.FindStringSubmatch(o.Name)
	if match == nil || o.Name != prefix+"/"+match[1]+".pbm.json" || m.Name != match[1] || m.OPID != match[2] || m.Type != "logical" || m.Status != "done" || m.Compression != "s2" || m.PBMVersion != "2.15.0" || m.MongoVersion != "8.0.32" || m.FCV != "8.0" || m.SrcBackup != "" || len(m.ShardRemap) != 0 || len(m.Namespaces) != 0 || m.Selective || m.Error != "" || m.Size <= 0 || m.First.T == 0 || m.Last.T == 0 || m.Last.before(m.First) || m.Start <= 0 || m.Completed < m.Start || m.Completed > now.Unix() || int64(m.Last.T) > m.Completed || len(m.Replsets) != 1 || m.Store.Type != "gcs" || m.Store.Name != "" || m.Store.Profile || m.Store.GCS.Bucket != bucket || m.Store.GCS.Prefix != prefix {
		return fail()
	}
	r := m.Replsets[0]
	if r.PBMVersion != "2.15.0" || r.MongoVersion != "8.0.32" || r.Name != replica || r.Node != member || r.Status != "done" || r.Error != "" || r.First != m.First || r.Last != m.Last || r.Start < m.Start || r.Completed < r.Start || r.Completed > m.Completed || (r.IsConfig != nil && *r.IsConfig) || (r.ConfigShard != nil && *r.ConfigShard) {
		return fail()
	}
	at, ok := retentionTime(o.TimeCreated)
	if !ok || at.Unix() < m.Completed {
		return fail()
	}
	return retention.Backup{Name: m.Name, MetadataObject: o.Name, MetadataGeneration: o.Generation, CompletedAt: time.Unix(m.Completed, 0).UTC(), RestoreTime: time.Unix(int64(m.Last.T), 0).UTC(), RestoreIncrement: m.Last.I, Bytes: size, ProviderHold: o.held(now)}, nil
}

var retentionChunkName = regexp.MustCompile(`^([0-9]{8})/([0-9]{14})-([0-9]+)\.([0-9]{14})-([0-9]+)\.oplog\.s2$`)

func parseRetentionChunk(o retentionObject, prefix, replica string, now time.Time) (retention.Chunk, error) {
	fail := func() (retention.Chunk, error) { return retention.Chunk{}, errRetention }
	root := prefix + "/pbmPitr/" + replica + "/"
	if !o.live() || !strings.HasPrefix(o.Name, root) {
		return fail()
	}
	match := retentionChunkName.FindStringSubmatch(strings.TrimPrefix(o.Name, root))
	if match == nil {
		return fail()
	}
	start, se := time.Parse("20060102150405", match[2])
	end, ee := time.Parse("20060102150405", match[4])
	si, sie := strconv.ParseUint(match[3], 10, 32)
	ei, eie := strconv.ParseUint(match[5], 10, 32)
	size, ze := strconv.ParseInt(o.Size, 10, 64)
	if se != nil || ee != nil || sie != nil || eie != nil || ze != nil || size <= 0 || start.Format("20060102") != match[1] || strconv.FormatUint(si, 10) != match[3] || strconv.FormatUint(ei, 10) != match[5] || start.Unix() <= 0 || end.Unix() > math.MaxUint32 || end.After(now) || end.Before(start) || (end.Equal(start) && ei <= si) {
		return fail()
	}
	return retention.Chunk{Name: o.Name, Start: start.UTC(), StartIncrement: uint32(si), End: end.UTC(), EndIncrement: uint32(ei), Bytes: size, ProviderHold: o.held(now)}, nil
}

// retentionMetadataReads bounds how many PBM metadata objects a retention
// preview reads at once (coordinator decision under owner delegation, 6 Dec
// 2026): at live provider speed one read takes about 3 s, so reading the
// 1,024 allowed backups one at a time could not finish inside the preview's
// 10-minute observation. Each read keeps its own timeout and identity check.
const retentionMetadataReads = 8

// classifyRetentionObjects groups only recognized live objects. Unknown names,
// noncurrent generations and historical prefixes remain outside candidates.
// Backup metadata is read retentionMetadataReads at a time; the result is the
// same as reading it in listing order, and the first failed, unsupported or
// malformed metadata object refuses the whole classification.
func classifyRetentionObjects(ctx context.Context, s retentionStorage, prefix, replica, member string, now time.Time, read func(context.Context, retentionObject) ([]byte, error)) (retention.Snapshot, []string, error) {
	return classifyRetentionObjectsWithin(ctx, retentionMetadataReads, s, prefix, replica, member, now, read)
}

// classifyRetentionObjectsWithin is classifyRetentionObjects with an explicit
// read limit (tests compare limit 1, in listing order, with the production
// limit).
func classifyRetentionObjectsWithin(ctx context.Context, limit int, s retentionStorage, prefix, replica, member string, now time.Time, read func(context.Context, retentionObject) ([]byte, error)) (retention.Snapshot, []string, error) {
	snapshot := retention.Snapshot{Prefix: prefix, ObservedAt: now, Backups: []retention.Backup{}, Chunks: []retention.Chunk{}}
	if ctx == nil || ctx.Err() != nil || limit < 1 || read == nil {
		return snapshot, nil, errRetention
	}
	unknown := []string{}
	consumed := map[string]bool{}
	// First, in listing order: recognized metadata objects (at most 1,024
	// backups) and PITR chunks. No metadata is read yet.
	var metadata []retentionObject
	for _, o := range s.Objects {
		if !o.live() || !strings.HasPrefix(o.Name, prefix+"/") {
			continue
		}
		if restoreMetadataName.MatchString(o.Name) && !strings.Contains(strings.TrimPrefix(o.Name, prefix+"/"), "/") {
			if len(metadata) >= 1024 {
				return snapshot, nil, errRetention
			}
			metadata = append(metadata, o)
		} else if strings.HasPrefix(o.Name, prefix+"/pbmPitr/") {
			chunk, err := parseRetentionChunk(o, prefix, replica, now)
			if err != nil {
				return snapshot, nil, err
			}
			snapshot.Chunks = append(snapshot.Chunks, chunk)
			consumed[o.Name] = true
		}
	}
	backups, err := readRetentionBackups(ctx, limit, metadata, s.Bucket, prefix, replica, member, now, read)
	if err != nil {
		return snapshot, nil, err
	}
	// Then, again in listing order, each backup with its data objects.
	for i, b := range backups {
		dataObjects := 0
		for _, data := range s.Objects {
			if data.live() && strings.HasPrefix(data.Name, prefix+"/"+b.Name+"/") {
				n, _ := strconv.ParseInt(data.Size, 10, 64)
				if b.Bytes > math.MaxInt64-n {
					return snapshot, nil, errRetention
				}
				b.Bytes += n
				b.ProviderHold = b.ProviderHold || data.held(now)
				consumed[data.Name] = true
				dataObjects++
			}
		}
		if dataObjects == 0 {
			return snapshot, nil, errRetention
		}
		snapshot.Backups = append(snapshot.Backups, b)
		consumed[metadata[i].Name] = true
	}
	for _, o := range s.Objects {
		if o.live() && !consumed[o.Name] {
			unknown = append(unknown, o.Name)
		}
	}
	return snapshot, unknown, nil
}

// readRetentionBackups reads and parses every metadata object, at most limit
// at a time, and returns the backups in the objects' order. The first failure
// cancels the reads in flight and stops further dispatch; no partial result is
// returned.
func readRetentionBackups(ctx context.Context, limit int, objects []retentionObject, bucket, prefix, replica, member string, now time.Time, read func(context.Context, retentionObject) ([]byte, error)) ([]retention.Backup, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		mu      sync.Mutex
		next    int
		failure error
		backups = make([]retention.Backup, len(objects))
	)
	// take returns the next object to read, or false once every object was
	// dispatched or a read failed.
	take := func() (int, bool) {
		mu.Lock()
		defer mu.Unlock()
		if failure != nil || next >= len(objects) || ctx.Err() != nil {
			return 0, false
		}
		next++
		return next - 1, true
	}
	fail := func(err error) {
		mu.Lock()
		if failure == nil {
			failure = err
		}
		mu.Unlock()
		cancel()
	}
	var wg sync.WaitGroup
	for range min(limit, len(objects)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i, ok := take()
				if !ok {
					return
				}
				raw, err := read(ctx, objects[i])
				if err != nil {
					fail(err)
					return
				}
				b, err := parseRetentionMetadata(raw, objects[i], bucket, prefix, replica, member, now)
				clear(raw)
				if err != nil {
					fail(err)
					return
				}
				mu.Lock()
				backups[i] = b
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if failure != nil {
		return nil, failure
	}
	if ctx.Err() != nil || next != len(objects) {
		return nil, errRetention
	}
	return backups, nil
}

func sameRetentionStorage(a, b retentionStorage) bool {
	left, _ := json.Marshal(a)
	right, _ := json.Marshal(b)
	return bytes.Equal(left, right)
}
