// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

var errRecoveryMaterial = errors.New("host recovery material unavailable or invalid; preserve original claim")

// These files are never mounted in a container or returned to the controller.
// They survive initialization-job cleanup and descriptor closure. Local custody
// is not Secret Manager escrow or a recovery proof after loss of the host.
var recoveryNames = [...]string{"ca.pem", "ca.key", "root-password", "pbm-password", "mongod-keyfile"}

func clearRecoveryMaterial(files map[string][]byte) {
	for _, data := range files {
		clear(data)
	}
}

func (c *Claim) recoveryMaterialFiles(input InitializationInputs, now time.Time) (map[string][]byte, error) {
	jobs, err := c.materialFiles(input.Jobs, now)
	if err != nil {
		return nil, errRecoveryMaterial
	}
	defer clearRecoveryMaterial(jobs)
	files := map[string][]byte{
		"ca.pem":         append([]byte(nil), input.Jobs.CA...),
		"ca.key":         input.AuthorityKey.CopyBytes(),
		"root-password":  append([]byte(nil), jobs["secrets/root-password"]...),
		"pbm-password":   append([]byte(nil), jobs["secrets/pbm-password"]...),
		"mongod-keyfile": input.Mongo.ReplicaKey.CopyBytes(),
	}
	valid := false
	defer func() {
		if !valid {
			clearRecoveryMaterial(files)
		}
	}()
	if !bytes.Equal(input.Jobs.CA, input.Mongo.CA) || len(files["root-password"]) != 43 || len(files["pbm-password"]) != 43 || !validMongoReplicaKey(files["mongod-keyfile"]) || len(files["ca.key"]) == 0 || len(files["ca.key"]) > 16<<10 {
		return nil, errRecoveryMaterial
	}
	block, rest := pem.Decode(files["ca.key"])
	if block == nil || block.Type != "RSA PRIVATE KEY" || len(block.Headers) != 0 || len(rest) != 0 || !bytes.Equal(pem.EncodeToMemory(block), files["ca.key"]) {
		return nil, errRecoveryMaterial
	}
	pair, err := tls.X509KeyPair(files["ca.pem"], files["ca.key"])
	if err != nil || len(pair.Certificate) != 1 {
		return nil, errRecoveryMaterial
	}
	key, ok := pair.PrivateKey.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() != 3072 || key.Validate() != nil {
		return nil, errRecoveryMaterial
	}
	valid = true
	return files, nil
}

// Called only inside admitted native initialization. The create-only intent
// fences interruptions, including an incomplete file write. No adoption, repair,
// overwrite, cleanup or retry is performed on an uncertain previous attempt.
func (c *Claim) stageRecovery(ctx context.Context, input InitializationInputs) (*StagedInputs, error) {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return nil, errRecoveryMaterial
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.initializationAttempted || c.active != "" || c.check(ctx, walltime.Now()) != nil {
		return nil, errRecoveryMaterial
	}
	files, err := c.recoveryMaterialFiles(input, walltime.Now())
	if err != nil {
		return nil, err
	}
	defer clearRecoveryMaterial(files)
	record := struct {
		Schema         string    `json:"schema"`
		ClaimSHA256    string    `json:"claimSHA256"`
		CASHA256       string    `json:"caSHA256"`
		CreatedAt      time.Time `json:"createdAt"`
		EscrowVerified bool      `json:"escrowVerified"`
	}{"HostRecoveryMaterialIntentV1", c.Digest(), c.record.Request.CASHA256, walltime.Now(), false}
	if c.check(ctx, walltime.Now()) != nil || writeStageRecord(c.root, "host.recovery.intent.json", record) != nil {
		return nil, errRecoveryMaterial
	}
	staged := &StagedInputs{claim: c, closed: new(bool)}
	complete := false
	defer func() {
		if !complete {
			staged.closeLocked()
		}
	}()
	if err := staged.directory("recovery", false); err != nil {
		return nil, errRecoveryMaterial
	}
	for _, name := range recoveryNames {
		if c.check(ctx, walltime.Now()) != nil || staged.write("recovery/"+name, files[name], os.Geteuid(), os.Getegid()) != nil {
			return nil, errRecoveryMaterial
		}
	}
	for _, directory := range staged.directories {
		if directory.file.Sync() != nil {
			return nil, errRecoveryMaterial
		}
	}
	if syncRoot(c.root) != nil || staged.verifyLocked(ctx, walltime.Now()) != nil {
		return nil, errRecoveryMaterial
	}
	record.Schema = "HostRecoveryMaterialResultV1"
	record.CreatedAt = walltime.Now()
	if c.check(ctx, record.CreatedAt) != nil || writeStageRecord(c.root, "host.recovery.result.json", record) != nil {
		return nil, errRecoveryMaterial
	}
	complete = true
	return staged, nil
}
