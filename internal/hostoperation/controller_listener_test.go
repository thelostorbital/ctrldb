// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/hostpeer"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func listenerFixture(t *testing.T) (*os.Root, ValidatedRunnerInput, []byte, string, *http.Client) {
	t.Helper()
	root, raw, release, pin, client := enrollmentFixture(t)
	if _, err := enrollSession(context.Background(), root, raw, release, "0.1.1-dev", pin, client); err != nil {
		t.Fatal(err)
	}
	// Unix socket paths have a small OS limit. Move only this test-created tree.
	parent, err := os.MkdirTemp("/tmp", "ctrldb-listener-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(parent); err != nil {
			t.Error(err)
		}
	})
	name := root.Name()
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(name, filepath.Join(parent, "stack")); err != nil {
		t.Fatal(err)
	}
	root, err = os.OpenRoot(filepath.Join(parent, "stack"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	var outer SessionEnrollmentInput
	if json.Unmarshal(raw, &outer) != nil {
		t.Fatal("fixture")
	}
	input, err := ParseRunnerInput(outer.RunnerInput, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	return root, input, release, pin, client
}
func TestControllerListenerOneUseAndPreservedState(t *testing.T) {
	root, input, release, pin, client := listenerFixture(t)
	endpoint, err := input.listenController(context.Background(), root, release, "0.1.1-dev", pin, client)
	if err != nil {
		t.Fatal(err)
	}
	defer endpoint.Close()
	conn, err := net.Dial("unix", filepath.Join(root.Name(), "controller.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	peer := func(*net.UnixConn) (hostpeer.Credentials, error) {
		return hostpeer.Credentials{PID: 123, UID: 0, GID: 0}, nil
	}
	accepted, err := endpoint.acceptRunner(context.Background(), 123, peer)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = accepted.Close() }()
	if _, err := endpoint.acceptRunner(context.Background(), 123, peer); err == nil {
		t.Fatal("second acceptance allowed")
	}
	endpoint.Close()
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var data [1]byte
	if _, err := conn.Read(data[:]); err == nil {
		t.Fatal("close did not disconnect peer")
	} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatal("close left connection open")
	}
	for _, name := range []string{"controller.sock", "controller-listener.intent.json", "controller-listener.result.json"} {
		if _, err := root.Lstat(name); err != nil {
			t.Fatal("endpoint deleted state", name, err)
		}
	}
	if _, err := input.listenController(context.Background(), root, release, "0.1.1-dev", pin, client); err == nil {
		t.Fatal("endpoint replay accepted")
	}
	if _, err := root.Lstat(claimName); !os.IsNotExist(err) {
		t.Fatal("listener created execution claim", err)
	}
}
func TestControllerListenerRefusesBeforeCreation(t *testing.T) {
	for _, fault := range []string{"missing completion", "wrong key", "existing endpoint", "existing claim", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			root, input, release, pin, client := listenerFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "missing completion":
				if err := root.Remove("controller-enrollment.result.json"); err != nil {
					t.Fatal(err)
				}
			case "wrong key":
				pin = "invalid"
			case "existing endpoint", "existing claim":
				name := "controller.sock"
				if fault == "existing claim" {
					name = claimName
				}
				if err := writeEnrollmentFile(root, name, []byte("original")); err != nil {
					t.Fatal(err)
				}
			case "canceled":
				cancel()
			}
			before, err := os.ReadDir(root.Name())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := input.listenController(ctx, root, release, "0.1.1-dev", pin, client); err == nil {
				t.Fatal("invalid listener admitted")
			}
			after, err := os.ReadDir(root.Name())
			if err != nil || len(before) != len(after) {
				t.Fatal("refusal changed directory", err)
			}
		})
	}
}
func TestControllerListenerRejectsPeerAndInterruptsAccept(t *testing.T) {
	for _, fault := range []string{"pid", "uid", "cancel", "replacement"} {
		t.Run(fault, func(t *testing.T) {
			root, input, release, pin, client := listenerFixture(t)
			endpoint, err := input.listenController(context.Background(), root, release, "0.1.1-dev", pin, client)
			if err != nil {
				t.Fatal(err)
			}
			defer endpoint.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			peer := func(*net.UnixConn) (hostpeer.Credentials, error) {
				value := hostpeer.Credentials{PID: 123}
				if fault == "pid" {
					value.PID = 124
				}
				if fault == "uid" {
					value.UID = 1000
				}
				if fault == "replacement" {
					if err := root.Rename("controller.sock", "original.sock"); err != nil {
						t.Fatal(err)
					}
					if err := writeEnrollmentFile(root, "controller.sock", []byte("replacement")); err != nil {
						t.Fatal(err)
					}
				}
				return value, nil
			}
			if fault == "cancel" {
				timer := time.AfterFunc(20*time.Millisecond, cancel)
				defer timer.Stop()
			} else {
				conn, err := net.Dial("unix", filepath.Join(root.Name(), "controller.sock"))
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = conn.Close() }()
			}
			if conn, err := endpoint.acceptRunner(ctx, 123, peer); err == nil || conn != nil {
				t.Fatal("invalid peer accepted")
			}
			if !endpoint.attempted.Load() {
				t.Fatal("failed attempt not consumed")
			}
		})
	}
}

func TestControllerListenerZeroValueRefuses(t *testing.T) {
	var empty ControllerListener
	empty.Close()
	if conn, err := empty.AcceptRunner(context.Background(), 123); err == nil || conn != nil {
		t.Fatal("zero listener admitted")
	}
}
