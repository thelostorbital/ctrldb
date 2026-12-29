// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestAgentSessionRefusesUnstampedBuild(t *testing.T) {
	var out, diagnostics bytes.Buffer
	if run(context.Background(), []string{"run-session", "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64)}, io.NopCloser(strings.NewReader("")), &out, &diagnostics) == 0 || out.Len() != 0 || !strings.Contains(diagnostics.String(), "release trust is not configured") {
		t.Fatal("unstamped session admitted")
	}
}
func TestAgentRelayForwardsAndCancelsBlockedPipe(t *testing.T) {
	agent, runner := net.Pipe()
	defer func() { _ = runner.Close() }()
	input, controllerWriter := io.Pipe()
	defer func() { _ = input.Close(); _ = controllerWriter.Close() }()
	controllerReader, output := io.Pipe()
	defer func() { _ = controllerReader.Close(); _ = output.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- relaySession(ctx, input, output, agent) }()
	if err := runner.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	readDone := make(chan string, 1)
	go func() {
		p := make([]byte, 7)
		_, err := io.ReadFull(runner, p)
		if err != nil {
			readDone <- ""
			return
		}
		readDone <- string(p)
	}()
	if _, err := controllerWriter.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if got := <-readDone; got != "request" {
		t.Fatal("controller data lost")
	}
	go func() {
		p := make([]byte, 5)
		_, err := io.ReadFull(controllerReader, p)
		if err != nil {
			readDone <- ""
			return
		}
		readDone <- string(p)
	}()
	if _, err := runner.Write([]byte("reply")); err != nil {
		t.Fatal(err)
	}
	if got := <-readDone; got != "reply" {
		t.Fatal("runner data lost")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("relay claimed terminal success")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked pipe prevented cancellation")
	}
	var one [1]byte
	if _, err := runner.Read(one[:]); err == nil {
		t.Fatal("canceled relay kept runner connection")
	}
}
func TestAgentRelayDisconnectIsNotSuccess(t *testing.T) {
	agent, runner := net.Pipe()
	_ = runner.Close()
	input, writer := io.Pipe()
	defer func() { _ = input.Close(); _ = writer.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := relaySession(ctx, input, io.Discard, agent); err == nil {
		t.Fatal("disconnection claimed completion")
	}
}
