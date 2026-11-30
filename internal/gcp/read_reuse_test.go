// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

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
