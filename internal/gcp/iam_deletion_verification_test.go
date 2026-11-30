// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

type iamDelayedDeletionRunner struct {
	inner             runner.Runner
	email             string
	uniqueID          string
	staleReads        int
	deleteCalls       int
	verificationReads int
	readFailure       bool
	nullInventory     bool
	cancel            context.CancelFunc
}

func (delayed *iamDelayedDeletionRunner) Run(ctx context.Context, request runner.Request) (runner.Result, error) {
	command := strings.Join(request.Arguments, " ")
	if strings.HasPrefix(command, "iam service-accounts delete ") {
		delayed.deleteCalls++
	}
	result, err := delayed.inner.Run(ctx, request)
	if err != nil || delayed.deleteCalls == 0 || !strings.HasPrefix(command, "iam service-accounts list ") {
		return result, err
	}
	delayed.verificationReads++
	if delayed.readFailure {
		return runner.Result{}, errors.New("inventory unavailable")
	}
	if delayed.nullInventory {
		result.Stdout = []byte("null")
		digest := sha256.Sum256(result.Stdout)
		result.StdoutSHA256 = hex.EncodeToString(digest[:])
		return result, nil
	}
	if delayed.staleReads > 0 {
		delayed.staleReads--
		var rows []iamServiceAccountListWire
		if err := json.Unmarshal(result.Stdout, &rows); err != nil {
			return runner.Result{}, err
		}
		rows = append(rows, iamServiceAccountListWire{Email: delayed.email, ProjectID: testProject, UniqueID: delayed.uniqueID})
		result.Stdout, err = json.Marshal(rows)
		digest := sha256.Sum256(result.Stdout)
		result.StdoutSHA256 = hex.EncodeToString(digest[:])
	}
	if delayed.cancel != nil {
		delayed.cancel()
	}
	return result, err
}

func TestIAMRollbackWaitsForDeletionInventoryWithoutRepeatingDelete(t *testing.T) {
	for _, mode := range []string{"eventual absence", "deadline", "cancellation", "read error", "null inventory"} {
		t.Run(mode, func(t *testing.T) {
			simulator := newIAMSimulator(t)
			client := testIAMClient(t, simulator)
			desired := testDesired(t)
			record, err := client.ApplyIdentities(context.Background(), testAuthorization(), testIdentityIntent(), desired)
			if err != nil {
				t.Fatal(err)
			}
			email := record.CreatedServiceAccounts[0]
			delayed := &iamDelayedDeletionRunner{inner: simulator, email: email, uniqueID: simulator.accounts[email], staleReads: 2}
			setIAMRunner(t, client, delayed)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "deadline":
				client.commandTimeout = 30 * time.Millisecond
			case "cancellation":
				delayed.cancel = cancel
			case "read error":
				delayed.readFailure = true
			case "null inventory":
				delayed.nullInventory = true
			}
			result, err := client.RollbackIdentities(ctx, testRollbackAuthorization(record), testIdentityIntent(), desired, record)
			if mode == "eventual absence" {
				if err != nil {
					t.Fatal(err)
				}
				if len(result.DeletedServiceAccounts) != len(record.CreatedServiceAccounts) || delayed.deleteCalls != len(record.CreatedServiceAccounts) || delayed.verificationReads != len(record.CreatedServiceAccounts)+2 {
					t.Fatal("did not verify delayed absence exactly once per original deletion")
				}
				return
			}
			kind := IAMFailureVerification
			if mode == "read error" {
				kind = IAMFailureProcess
			}
			if mode == "null inventory" {
				kind = IAMFailureSchema
			}
			assertIAMFailure(t, mode, err, kind)
			if delayed.deleteCalls != 1 || delayed.verificationReads != 1 || len(result.DeletedServiceAccounts) != 0 {
				t.Fatal("retried deletion, continued cleanup, or reported unverified absence")
			}
		})
	}
}
