// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// retentionManyBackups is a home bucket with n completed PBM backups (one
// every 6 hours), each with a data object, plus a PITR chunk and an unknown
// object; malformed names the backup whose metadata is unparseable (-1 none).
func retentionManyBackups(t *testing.T, n, malformed int) (retentionStorage, map[string][]byte, string, time.Time) {
	t.Helper()
	m0, _, now := retentionMetadataFixture()
	member := m0.Replsets[0].Node
	_, s, _ := retentionStorageFixture()
	s.Objects = nil
	content := map[string][]byte{}
	generation := 1000
	add := func(name string, raw []byte, at time.Time) {
		generation++
		o := retentionObject{Name: name, Generation: fmt.Sprint(generation), Metageneration: "1", TimeCreated: at.UTC().Format(time.RFC3339Nano), StorageClass: "STANDARD"}
		o = retentionMetadataObject(raw, o)
		s.Objects = append(s.Objects, o)
		content[name] = raw
	}
	for i := range n {
		start := now.Add(time.Duration(i-n) * 6 * time.Hour).Truncate(time.Second)
		oid := bson.NewObjectIDFromTimestamp(start)
		m := m0
		m.OPID, m.Name = oid.Hex(), "ctrldb-"+oid.Hex()
		m.Start, m.Completed = start.Unix(), start.Add(time.Minute).Unix()
		m.First, m.Last = retentionPBMTime{uint32(start.Unix()) + 5, 1}, retentionPBMTime{uint32(start.Unix()) + 50, uint32(i%7 + 1)}
		m.Replsets = []retentionPBMMember{m0.Replsets[0]}
		m.Replsets[0].Start, m.Replsets[0].Completed, m.Replsets[0].First, m.Replsets[0].Last = m.Start, m.Completed, m.First, m.Last
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if i == malformed {
			raw = []byte(`{"name":"` + m.Name + `",`)
		}
		add("staging/"+m.Name+"/rs0/metadata.json", bytes.Repeat([]byte{byte(i)}, 100+i), start.Add(30*time.Second))
		add("staging/"+m.Name+".pbm.json", raw, start.Add(2*time.Minute))
	}
	chunk := now.Add(-3 * time.Hour).Truncate(time.Second)
	add("staging/pbmPitr/rs0/"+chunk.Format("20060102")+"/"+chunk.Format("20060102150405")+"-1."+chunk.Add(10*time.Minute).Format("20060102150405")+"-2.oplog.s2", bytes.Repeat([]byte("o"), 64), chunk.Add(10*time.Minute))
	add("staging/unrecognized", []byte("x"), now.Add(-time.Hour))
	sortRetentionObjects(s.Objects)
	return s, content, member, now
}

func sortRetentionObjects(objects []retentionObject) {
	for i := 1; i < len(objects); i++ {
		for j := i; j > 0 && objects[j-1].Name > objects[j].Name; j-- {
			objects[j-1], objects[j] = objects[j], objects[j-1]
		}
	}
}

// retentionReadProbe serves metadata reads and records how many were
// dispatched and the most that ran at once.
type retentionReadProbe struct {
	mu                   sync.Mutex
	content              map[string][]byte
	running, most, reads int
}

func (p *retentionReadProbe) read(ctx context.Context, o retentionObject) ([]byte, error) {
	p.mu.Lock()
	p.reads++
	p.running++
	p.most = max(p.most, p.running)
	data := bytes.Clone(p.content[o.Name])
	p.mu.Unlock()
	defer func() { p.mu.Lock(); p.running--; p.mu.Unlock() }()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(time.Millisecond):
	}
	return data, nil
}

// Bounded parallel reads classify exactly as reading one at a time in
// listing order, and never exceed the reviewed limit.
func TestRetentionMetadataParallelReadsMatchSequential(t *testing.T) {
	s, content, member, now := retentionManyBackups(t, 400, -1)
	run := func(limit int) ([]byte, *retentionReadProbe) {
		probe := &retentionReadProbe{content: content}
		snapshot, unknown, err := classifyRetentionObjectsWithin(context.Background(), limit, s, "staging", "rs0", member, now, probe.read)
		if err != nil || len(snapshot.Backups) != 400 || len(snapshot.Chunks) != 1 || len(unknown) != 1 {
			t.Fatal("classification", limit, err, len(snapshot.Backups), len(snapshot.Chunks), unknown)
		}
		raw, err := json.Marshal(struct {
			Snapshot any
			Unknown  []string
		}{snapshot, unknown})
		if err != nil {
			t.Fatal(err)
		}
		return raw, probe
	}
	sequential, one := run(1)
	parallel, many := run(retentionMetadataReads)
	if !bytes.Equal(sequential, parallel) {
		t.Fatal("parallel classification differs from sequential")
	}
	if one.most != 1 || many.most > retentionMetadataReads || many.most < 2 || one.reads != 400 || many.reads != 400 {
		t.Fatal("read bounds", one.most, many.most, one.reads, many.reads)
	}
	// The production entry point uses the reviewed limit.
	if production, _, err := classifyRetentionObjects(context.Background(), s, "staging", "rs0", member, now, (&retentionReadProbe{content: content}).read); err != nil || production.Backups[0].Name == "" {
		t.Fatal("production classification", err)
	}
	if retentionMetadataReads != 8 {
		t.Fatal("reviewed metadata read limit changed")
	}
}

// The first malformed metadata refuses the classification, cancels reads in
// flight and stops further dispatch; nothing partial is returned.
func TestRetentionMetadataParallelReadsStopAtFirstMalformed(t *testing.T) {
	s, content, member, now := retentionManyBackups(t, 400, 200)
	probe := &retentionReadProbe{content: content}
	snapshot, unknown, err := classifyRetentionObjectsWithin(context.Background(), retentionMetadataReads, s, "staging", "rs0", member, now, probe.read)
	if err == nil || len(snapshot.Backups) != 0 || unknown != nil {
		t.Fatal("malformed metadata accepted or partial result returned", err, len(snapshot.Backups))
	}
	if probe.reads >= 400 || probe.reads < 201 {
		t.Fatal("reads not stopped after the malformed metadata", probe.reads)
	}
	// A failed read in the middle refuses too.
	small, content2, _, _ := retentionManyBackups(t, 40, -1)
	var middle string
	for _, o := range small.Objects {
		if restoreMetadataName.MatchString(o.Name) && middle == "" && o.Name > small.Objects[len(small.Objects)/2].Name {
			middle = o.Name
		}
	}
	probe = &retentionReadProbe{content: content2}
	failing := func(ctx context.Context, o retentionObject) ([]byte, error) {
		if o.Name == middle {
			return nil, errRestoreStorage
		}
		return probe.read(ctx, o)
	}
	if _, _, err := classifyRetentionObjectsWithin(context.Background(), retentionMetadataReads, small, "staging", "rs0", member, now, failing); err == nil || middle == "" {
		t.Fatal("failed metadata read accepted")
	}
	// A cancelled observation dispatches nothing.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	probe = &retentionReadProbe{content: content2}
	if _, _, err := classifyRetentionObjectsWithin(ctx, retentionMetadataReads, small, "staging", "rs0", member, now, probe.read); err == nil || probe.reads != 0 {
		t.Fatal("cancelled classification read metadata", probe.reads)
	}
}
