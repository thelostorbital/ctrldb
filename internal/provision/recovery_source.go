// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

// RecoverySourceValidity bounds how long a reviewed source may start a plan.
// The plan then carries it under its own validity, and apply compares the
// reviewed objects with a fresh listing before it copies any of them.
const RecoverySourceValidity = 2 * time.Hour

// RecoveryCopyLimit bounds one recovery copy. Larger databases need a longer
// host session than a deployment has (hostsession.MaxDuration).
const RecoveryCopyLimit = int64(200) << 30

// RecoveryObject is one object generation of the lost environment's
// second-region backup storage.
type RecoveryObject struct {
	Name       string `json:"name"`
	Generation string `json:"generation"`
	Size       string `json:"size"`
	CRC32C     string `json:"crc32c"`
}

// RecoverySource is the reviewed starting point of a deployment that recovers
// a lost environment: one completed CtrlDB backup and the oplog chunks that
// follow it without a gap, all read from the lost environment's DR bucket. It
// names no record of that environment and authorizes nothing by itself.
type RecoverySource struct {
	Schema        string        `json:"schema"`
	Account       string        `json:"account"`
	Project       string        `json:"project"`
	ProjectNumber string        `json:"projectNumber"`
	Bucket        string        `json:"bucket"`
	Prefix        string        `json:"prefix"`
	ReplicaSet    string        `json:"replicaSet"`
	Member        string        `json:"member"`
	MongoVersion  string        `json:"mongoVersion"`
	PBMVersion    string        `json:"pbmVersion"`
	Backup        RestoreBackup `json:"backup"`
	// FirstWriteSeconds is where the backup's own oplog starts. OplogSeconds is
	// the last second the copied chunks reach without a gap, or zero when no
	// chunk continues the backup and only the backup itself can be restored.
	FirstWriteSeconds uint32    `json:"firstWriteSeconds"`
	OplogSeconds      uint32    `json:"oplogSeconds"`
	CopyObjects       int64     `json:"copyObjects"`
	CopyBytes         int64     `json:"copyBytes"`
	ObjectsSHA256     string    `json:"objectsSha256"`
	CreatedAt         time.Time `json:"createdAt"`
	ValidUntil        time.Time `json:"validUntil"`
}

var (
	recoveryReplicaSet = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	recoveryBucket     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	recoveryVersion    = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$`)
	recoveryChunk      = regexp.MustCompile(`^([0-9]{8})/([0-9]{14})-(0|[1-9][0-9]{0,9})\.([0-9]{14})-(0|[1-9][0-9]{0,9})\.oplog\.s2$`)
	// A backup's own oplog pieces sit beside its data, without the day folder.
	recoveryBackupOplog = regexp.MustCompile(`^([0-9]{14})-(0|[1-9][0-9]{0,9})\.([0-9]{14})-(0|[1-9][0-9]{0,9})\.s2$`)
)

// RecoveryPoint is the newest second the recovered database can hold.
func (s RecoverySource) RecoveryPoint() time.Time {
	return time.Unix(int64(max(s.Backup.LastWriteSeconds, s.OplogSeconds)), 0).UTC()
}

// ParseRecoverySource accepts only the canonical bytes of a complete source.
func ParseRecoverySource(raw []byte) (RecoverySource, error) {
	var s RecoverySource
	if len(raw) == 0 || len(raw) > 64<<10 {
		return s, rejected("recovery source missing or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&s) != nil || decoder.More() {
		return RecoverySource{}, rejected("recovery source malformed")
	}
	canonical, err := json.Marshal(s)
	if err != nil || !bytes.Equal(canonical, raw) {
		return RecoverySource{}, rejected("recovery source not canonical")
	}
	if err := s.validate(); err != nil {
		return RecoverySource{}, err
	}
	return s, nil
}

func (s RecoverySource) validate() error {
	b := s.Backup
	switch {
	case s.Schema != "DeploymentRecoverySourceV1" || s.Account == "" || s.Project == "" || !teardownProjectNum.MatchString(s.ProjectNumber):
		return rejected("recovery source identity invalid")
	case !recoveryBucket.MatchString(s.Bucket) || !validRecoveryPrefix(s.Prefix) || !recoveryReplicaSet.MatchString(s.ReplicaSet) || !restoreMember.MatchString(s.Member):
		return rejected("recovery source storage invalid")
	case !recoveryVersion.MatchString(s.MongoVersion) || !recoveryVersion.MatchString(s.PBMVersion):
		return rejected("recovery source versions invalid")
	case !restoreBackupName.MatchString(b.Name) || b.MetadataObject != s.Prefix+"/"+b.Name+".pbm.json" || !restoreGeneration.MatchString(b.MetadataGeneration) || b.LastWriteSeconds == 0 || b.MetadataCreated.IsZero() || b.MetadataCreated.Location() != time.UTC:
		return rejected("recovery source backup invalid")
	case s.FirstWriteSeconds == 0 || s.FirstWriteSeconds > b.LastWriteSeconds || (s.OplogSeconds != 0 && s.OplogSeconds <= b.LastWriteSeconds):
		return rejected("recovery source recovery point invalid")
	case s.CopyObjects < 2 || s.CopyBytes <= 0 || s.CopyBytes > RecoveryCopyLimit || !teardownSHA256.MatchString(s.ObjectsSHA256):
		return rejected("recovery source copy invalid")
	case s.CreatedAt.IsZero() || s.CreatedAt.Location() != time.UTC || s.ValidUntil.Location() != time.UTC || !s.ValidUntil.After(s.CreatedAt) || s.ValidUntil.Sub(s.CreatedAt) > RecoverySourceValidity || s.RecoveryPoint().After(s.CreatedAt):
		return rejected("recovery source validity invalid")
	}
	return nil
}

// admitRecoverySource binds a reviewed source to the deployment that replaces
// the lost environment: the same account, project, replica set and pinned
// database versions, and no resource of the new environment in common with it.
func admitRecoverySource(c config.ProvisioningConfiguration, resources []Resource, account string, created time.Time, raw json.RawMessage) error {
	s, err := ParseRecoverySource(raw)
	if err != nil {
		return err
	}
	var manifest struct {
		Spec struct {
			MongoDB struct {
				MajorLine  string `json:"majorLine"`
				ReplicaSet string `json:"replicaSet"`
			} `json:"mongodb"`
			PBM struct {
				Version string `json:"version"`
				Prefix  string `json:"prefix"`
				PITR    struct {
					Enabled bool `json:"enabled"`
				} `json:"pitr"`
			} `json:"pbm"`
		} `json:"spec"`
	}
	if json.Unmarshal(c.Manifest().JSON(), &manifest) != nil {
		return rejected("recovery manifest projection")
	}
	m := manifest.Spec
	switch {
	case s.Account != account || s.Project != c.Project():
		return rejected("recovery source was reviewed for another account or project")
	case created.Before(s.CreatedAt) || !created.Before(s.ValidUntil):
		return rejected("recovery source is not current; review it again")
	case m.MongoDB.ReplicaSet != s.ReplicaSet:
		return rejected("the manifest's replica set must be the lost environment's: " + s.ReplicaSet)
	case !strings.HasPrefix(s.MongoVersion, m.MongoDB.MajorLine+".") || m.PBM.Version != s.PBMVersion:
		return rejected("the manifest's MongoDB line and PBM version must be the lost environment's")
	case m.PBM.Prefix != s.Prefix:
		return rejected("the manifest's backup prefix must be the lost environment's: " + s.Prefix)
	case !m.PBM.PITR.Enabled:
		return rejected("a recovery needs point-in-time recovery enabled in the manifest")
	case strings.HasPrefix(s.Member, c.Instance()+".") || s.Member == c.Instance()+":27017":
		return rejected("the new VM must have a different name from the lost one")
	}
	for _, r := range resources {
		if r.Kind == observation.ResourceBucket && r.Name == s.Bucket {
			return rejected("the new environment cannot use the lost environment's backup bucket")
		}
	}
	return nil
}

// RecoverySource returns the reviewed source of a current recovery plan, or
// false for an ordinary deployment.
func (p Plan) RecoverySource(at time.Time) (RecoverySource, bool, error) {
	review, err := p.Review(at)
	var wire planWire
	if err != nil || review.Validity != "current" || json.Unmarshal(p.encoded, &wire) != nil {
		return RecoverySource{}, false, rejected("current plan review required")
	}
	if len(wire.RecoverySource) == 0 {
		return RecoverySource{}, false, nil
	}
	s, err := ParseRecoverySource(wire.RecoverySource)
	return s, err == nil, err
}

func validRecoveryPrefix(prefix string) bool {
	return restorePrefixValue.MatchString(prefix) && !strings.HasSuffix(prefix, "/") && !strings.Contains(prefix, "//") && !slices.Contains(strings.Split(prefix, "/"), "..") && !slices.Contains(strings.Split(prefix, "/"), ".")
}

// recoveryPosition is one oplog position: a second and its increment.
type recoveryPosition struct{ seconds, increment uint32 }

func (p recoveryPosition) before(o recoveryPosition) bool {
	return p.seconds < o.seconds || (p.seconds == o.seconds && p.increment < o.increment)
}

// RecoveryWrites are the first and last oplog positions of the chosen backup,
// from its own PBM metadata.
type RecoveryWrites struct {
	FirstSeconds, FirstIncrement uint32
	LastSeconds, LastIncrement   uint32
}

// SelectRecoveryObjects returns the exact objects one recovery copies, in name
// order: the backup's metadata, its data, and every oplog chunk that follows
// it without a gap. It also returns the last second those chunks reach (zero
// when none continues the backup). A chunk after a gap is never selected, so
// the copied storage cannot suggest a recovery point that it does not hold.
// A nonzero through ignores every chunk that ends after that second, so a
// fresh listing of storage that is still growing selects what was reviewed.
func SelectRecoveryObjects(objects []RecoveryObject, prefix, replica, backup string, writes RecoveryWrites, through uint32) ([]RecoveryObject, uint32, error) {
	first, last := recoveryPosition{writes.FirstSeconds, writes.FirstIncrement}, recoveryPosition{writes.LastSeconds, writes.LastIncrement}
	if !validRecoveryPrefix(prefix) || !recoveryReplicaSet.MatchString(replica) || !restoreBackupName.MatchString(backup) || first.seconds == 0 || last.before(first) {
		return nil, 0, rejected("recovery selection invalid")
	}
	type chunk struct {
		object     RecoveryObject
		start, end recoveryPosition
	}
	var selected []RecoveryObject
	var chunks []chunk
	metadata, data := 0, 0
	root := prefix + "/pbmPitr/" + replica + "/"
	for _, o := range objects {
		switch {
		case o.Name == prefix+"/"+backup+".pbm.json":
			metadata++
			selected = append(selected, o)
		case strings.HasPrefix(o.Name, prefix+"/"+backup+"/"):
			data++
			selected = append(selected, o)
		case strings.HasPrefix(o.Name, root):
			start, end, ok := recoveryChunkRange(strings.TrimPrefix(o.Name, root))
			if !ok {
				return nil, 0, rejected("recovery oplog chunk name not recognized")
			}
			chunks = append(chunks, chunk{o, start, end})
		}
	}
	if metadata != 1 || data == 0 {
		return nil, 0, rejected("recovery backup is incomplete in the second-region storage")
	}
	slices.SortFunc(chunks, func(a, b chunk) int {
		return cmp.Or(cmp.Compare(a.start.seconds, b.start.seconds), cmp.Compare(a.start.increment, b.start.increment), cmp.Compare(a.object.Name, b.object.Name))
	})
	covered := last
	for _, c := range chunks {
		if !first.before(c.end) {
			continue // Ends before the backup's own oplog starts.
		}
		if covered.before(c.start) || (through != 0 && c.end.seconds > through) {
			break // A gap, or past the reviewed end: nothing after it is used.
		}
		selected = append(selected, c.object)
		if covered.before(c.end) {
			covered = c.end
		}
	}
	slices.SortFunc(selected, func(a, b RecoveryObject) int { return strings.Compare(a.Name, b.Name) })
	oplog := uint32(0)
	if covered.seconds > last.seconds {
		oplog = covered.seconds
	}
	return selected, oplog, nil
}

func recoveryChunkRange(name string) (start, end recoveryPosition, ok bool) {
	match := recoveryChunk.FindStringSubmatch(name)
	if match == nil {
		return start, end, false
	}
	start, startOK := parseRecoveryPosition(match[2], match[3])
	end, endOK := parseRecoveryPosition(match[4], match[5])
	return start, end, startOK && endOK && strings.HasPrefix(match[2], match[1]) && start.before(end)
}

func parseRecoveryPosition(at, increment string) (recoveryPosition, bool) {
	t, err := time.Parse("20060102150405", at)
	i, otherErr := strconv.ParseUint(increment, 10, 32)
	if err != nil || otherErr != nil || t.Unix() <= 0 || t.Unix() > int64(^uint32(0)) {
		return recoveryPosition{}, false
	}
	return recoveryPosition{uint32(t.Unix()), uint32(i)}, true
}

// RecoveryOplogJoins reports whether the oplog pieces among a backup's own
// files (named relative to its replica set) cover it from its first write to
// its last without a gap.
func RecoveryOplogJoins(files map[string]bool, writes RecoveryWrites) bool {
	type piece struct{ start, end recoveryPosition }
	var pieces []piece
	for name := range files {
		name, ok := strings.CutPrefix(name, "oplog/")
		if !ok {
			continue
		}
		match := recoveryBackupOplog.FindStringSubmatch(name)
		if match == nil {
			return false
		}
		start, startOK := parseRecoveryPosition(match[1], match[2])
		end, endOK := parseRecoveryPosition(match[3], match[4])
		if !startOK || !endOK || end.before(start) {
			return false
		}
		pieces = append(pieces, piece{start, end})
	}
	slices.SortFunc(pieces, func(a, b piece) int {
		return cmp.Or(cmp.Compare(a.start.seconds, b.start.seconds), cmp.Compare(a.start.increment, b.start.increment))
	})
	covered, last := recoveryPosition{writes.FirstSeconds, writes.FirstIncrement}, recoveryPosition{writes.LastSeconds, writes.LastIncrement}
	for _, p := range pieces {
		if covered.before(p.start) {
			return false
		}
		if covered.before(p.end) {
			covered = p.end
		}
	}
	return len(pieces) != 0 && !covered.before(last)
}

// RecoveryObjectsDigest binds the exact generations and contents of a copy.
func RecoveryObjectsDigest(objects []RecoveryObject) (digest string, total int64, err error) {
	if len(objects) < 2 || len(objects) > 100_000 {
		return "", 0, rejected("recovery object count")
	}
	for i, o := range objects {
		size, err := strconv.ParseInt(o.Size, 10, 64)
		if err != nil || size < 0 || strconv.FormatInt(size, 10) != o.Size || !restoreGeneration.MatchString(o.Generation) || o.CRC32C == "" || (i > 0 && objects[i-1].Name >= o.Name) || total > RecoveryCopyLimit-size {
			return "", 0, rejected("recovery object invalid, or more than the recovery copy limit")
		}
		total += size
	}
	raw, err := json.Marshal(objects)
	if err != nil {
		return "", 0, rejected("recovery object encoding")
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), total, nil
}
