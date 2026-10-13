// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

func TestStableReadsAreInvalidatedOnlyByMutationsThatChangeThem(t *testing.T) {
	for args, want := range map[string][]string{
		"compute networks describe 2001":           {"network"},
		"compute networks subnets describe 3001":   {"network"},
		"compute firewall-rules describe 7001":     {"firewall"},
		"compute disks describe 7101":              {"disk", "instance"},
		"compute addresses describe 5001":          {"address", "instance"},
		"compute operations describe operation-x":  {"operation"},
		"iam service-accounts get-iam-policy 6002": {"identity", "transfer"},
		"compute instances describe 8101":          nil,
		"compute instances get-serial-port-output": nil,
	} {
		if got := stableReadKinds(splitWords(args)); !slices.Equal(got, want) {
			t.Fatal(args, got)
		}
	}
}

func TestOnlyAFinishedOperationIsReused(t *testing.T) {
	if !doneOperation([]byte(`{"name":"operation-1","status":"DONE"}`)) || doneOperation([]byte(`{"name":"operation-1","status":"RUNNING"}`)) || doneOperation([]byte(`not json`)) {
		t.Fatal("operation finality")
	}
	now := time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC)
	c := &ReadClient{clock: func() time.Time { return now }}
	c.reuseIdentities()
	reads := 0
	read := func(status string) func() (runner.Result, error) {
		return func() (runner.Result, error) {
			reads++
			var out runner.Result
			out.Stdout = []byte(`{"status":"` + status + `"}`)
			return out, nil
		}
	}
	target := []string{"compute", "operations", "describe", "operation-1"}
	// A running operation is dropped after each read, so polling progresses.
	for range 2 {
		out, err := c.reusedReadFor(context.Background(), "run", target, []string{"operation"}, 0, read("RUNNING"))
		if err != nil {
			t.Fatal(err)
		}
		if !doneOperation(out.Stdout) {
			c.forgetRead("run", target)
		}
	}
	if reads != 2 {
		t.Fatal("running operation reused", reads)
	}
	for range 3 {
		if out, err := c.reusedReadFor(context.Background(), "run", target, []string{"operation"}, 0, read("DONE")); err != nil || !bytes.Contains(out.Stdout, []byte("DONE")) {
			t.Fatal(err)
		}
	}
	if reads != 3 {
		t.Fatal("finished operation re-read", reads)
	}
	// A deletion invalidates every reused read.
	noteProviderMutation("all")
	if _, err := c.reusedReadFor(context.Background(), "run", target, []string{"operation"}, 0, read("DONE")); err != nil || reads != 4 {
		t.Fatal("reused across a deletion", reads, err)
	}
}

func splitWords(s string) []string {
	var out []string
	for _, w := range bytes.Fields([]byte(s)) {
		out = append(out, string(w))
	}
	return out
}

func TestFreshReadsObserveAgainAndRefreshTheReusedResult(t *testing.T) {
	now := time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC)
	c := &ReadClient{clock: func() time.Time { return now }}
	c.reuseIdentities()
	reads := 0
	read := func() (runner.Result, error) {
		reads++
		var out runner.Result
		out.Stdout = []byte{byte('0' + reads)}
		return out, nil
	}
	target := []string{"compute", "networks", "describe", "2001"}
	first, _ := c.reusedReadFor(context.Background(), "run", target, []string{"network"}, 0, read)
	if again, _ := c.reusedReadFor(context.Background(), "run", target, []string{"network"}, 0, read); reads != 1 || !bytes.Equal(again.Stdout, first.Stdout) {
		t.Fatal("trusted read repeated", reads)
	}
	fresh, _ := c.reusedReadFor(withFreshReads(context.Background()), "run", target, []string{"network"}, 0, read)
	if reads != 2 || bytes.Equal(fresh.Stdout, first.Stdout) {
		t.Fatal("custody gate reused a read", reads)
	}
	if later, _ := c.reusedReadFor(context.Background(), "run", target, []string{"network"}, 0, read); reads != 2 || !bytes.Equal(later.Stdout, fresh.Stdout) {
		t.Fatal("fresh observation not kept for reuse", reads)
	}
	c.forgetReads()
	if _, err := c.reusedReadFor(context.Background(), "run", target, []string{"network"}, 0, read); err != nil || reads != 3 {
		t.Fatal("final inventory reused a read", reads)
	}
}
