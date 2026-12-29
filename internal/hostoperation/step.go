// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostcatalog"
	"github.com/thelostorbital/ctrldb/internal/hostinstall"
)

type Attempt struct {
	owner       *Claim
	consumed    *bool
	script      hostcatalog.Script
	claimDigest string
	recordName  string
	record      []byte
	identity    os.FileInfo
}

func (a Attempt) Script() hostcatalog.Script { return a.script }
func (a Attempt) ClaimDigest() string        { return a.claimDigest }
func (a Attempt) RecordName() string         { return a.recordName }

// StartStep durably records an execution intent once. Existing intent, even for
// an interrupted or apparently completed step, blocks redispatch. A returned
// attempt is not evidence that a process was started or a provider was mutated.
func (c *Claim) StartStep(ctx context.Context, id string, now time.Time) (Attempt, error) {
	if c == nil {
		return Attempt{}, errors.New("missing host claim")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.startStepLocked(ctx, id, now, "")
}

// Caller holds c.mu. A nonempty predecessor is used only by verified engine
// admission to transfer the existing fence directly, without an unlocked gap.
func (c *Claim) startStepLocked(ctx context.Context, id string, now time.Time, predecessor string) (Attempt, error) {
	return c.startOrderedStepLocked(ctx, id, now, predecessor, 0)
}

// Only verified engine sequencing calls this with a nonzero index, after
// original successful completion and container-removal evidence is checked.
// The public StartStep path always uses index zero and an empty predecessor.
func (c *Claim) startOrderedStepLocked(ctx context.Context, id string, now time.Time, predecessor string, index int) (Attempt, error) {
	if err := c.check(ctx, now); err != nil {
		return Attempt{}, err
	}
	if index < 0 || index >= len(c.record.Request.Scripts) || c.record.Request.Scripts[index] != id {
		return Attempt{}, errors.New("host step is out of order")
	}
	if c.active != predecessor || (index == 0 && predecessor != "" && predecessor != engineStartStep) || (index > 0 && predecessor != c.record.Request.Scripts[index-1]) {
		return Attempt{}, errors.New("another host step remains unreconciled")
	}
	ctx, cancel := context.WithTimeout(ctx, c.record.Request.ExpiresAt.Sub(now))
	defer cancel()
	allowed := false
	for _, candidate := range c.record.Request.Scripts {
		if candidate == id {
			allowed = true
		}
	}
	if !allowed {
		return Attempt{}, errors.New("script absent from approved host operation")
	}
	script, err := hostcatalog.Lookup(id)
	if err != nil {
		return Attempt{}, err
	}
	// Verify the script from disk again immediately before persisting dispatch
	// intent. Compare its inode/type/mode and contents with the verified release.
	name := ".release-" + c.bundle.Digest() + "/scripts/" + id + ".js"
	before, err := c.root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm() != 0640 || before.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || before.Size() != int64(len(script.Bytes())) {
		return Attempt{}, errors.New("host script identity changed")
	}
	file, err := c.root.Open(name)
	if err != nil {
		return Attempt{}, errors.New("host script unavailable")
	}
	info, statErr := file.Stat()
	data, readErr := readScript(file, len(script.Bytes()))
	closeErr := file.Close()
	if statErr != nil || readErr != nil || closeErr != nil || !os.SameFile(before, info) || string(data) != string(script.Bytes()) {
		return Attempt{}, errors.New("host script differs from signed catalog")
	}
	if err := c.check(ctx, now); err != nil {
		return Attempt{}, err
	}
	recordName := "operation-" + c.record.Request.OperationID + "-" + id + ".attempt.json"
	document := struct {
		Schema       string    `json:"schema"`
		ClaimSHA256  string    `json:"claimSHA256"`
		ScriptID     string    `json:"scriptId"`
		ScriptSHA256 string    `json:"scriptSHA256"`
		StartedAt    time.Time `json:"startedAt"`
	}{"HostStepAttemptV1", c.Digest(), id, script.SHA256(), now.UTC()}
	encoded, err := json.Marshal(document)
	if err != nil {
		return Attempt{}, errors.New("host attempt encoding failed")
	}
	c.active = id
	output, err := c.root.OpenFile(recordName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return Attempt{}, errors.New("host step already attempted or record unavailable")
	}
	defer func() { _ = output.Close() }()
	n, err := output.Write(encoded)
	if err != nil || n != len(encoded) {
		return Attempt{}, errors.New("host step intent incomplete; do not dispatch")
	}
	if err := output.Sync(); err != nil {
		return Attempt{}, errors.New("host step intent durability unknown; do not dispatch")
	}
	if err := syncRoot(c.root); err != nil {
		return Attempt{}, err
	}
	if err := c.check(ctx, now); err != nil {
		return Attempt{}, err
	}
	identity, err := output.Stat()
	if err != nil || verifyEngineRecord(c.root, recordName, encoded, identity) != nil {
		return Attempt{}, errors.New("host attempt evidence changed before dispatch")
	}
	return Attempt{owner: c, consumed: new(bool), script: script, claimDigest: c.Digest(), recordName: recordName, record: encoded, identity: identity}, nil
}

func readScript(file *os.File, size int) ([]byte, error) {
	return io.ReadAll(io.LimitReader(file, int64(size)+1))
}

// BeginDispatch is the single-use boundary consumed by the sealed runtime
// adapter immediately before process creation. Copies share consumption state.
// Failure or cancellation after this point never makes the attempt reusable.
func (a Attempt) BeginDispatch(ctx context.Context, now time.Time) (hostcatalog.Script, error) {
	if a.owner == nil || a.consumed == nil {
		return hostcatalog.Script{}, errors.New("missing host execution attempt")
	}
	c := a.owner
	c.mu.Lock()
	defer c.mu.Unlock()
	if *a.consumed {
		return hostcatalog.Script{}, errors.New("host execution attempt already consumed")
	}
	*a.consumed = true
	if err := c.check(ctx, now); err != nil {
		return hostcatalog.Script{}, err
	}
	if c.active != a.script.ID() || c.Digest() != a.claimDigest || verifyEngineRecord(c.root, a.recordName, a.record, a.identity) != nil {
		return hostcatalog.Script{}, errors.New("host execution attempt changed")
	}
	ctx, cancel := context.WithTimeout(ctx, c.record.Request.ExpiresAt.Sub(now))
	defer cancel()
	current, err := hostinstall.Inspect(ctx, c.root, c.key)
	if err != nil || current.Digest() != c.bundle.Digest() {
		return hostcatalog.Script{}, errors.New("host release changed before dispatch")
	}
	if err := c.check(ctx, now); err != nil {
		return hostcatalog.Script{}, err
	}
	return a.script, nil
}
