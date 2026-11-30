// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
)

func controlTarget() ControlReadTarget {
	return ControlReadTarget{Control: hostlock.Target{Project: "example-project", ProjectNumber: "123456789", Environment: "example-env", Bucket: "example-control", BucketGeneration: "12345", BucketCreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}, InstanceID: "98765", Instance: "example-vm", Zone: "us-central1-a", ServiceAccount: "example-host@example-project.iam.gserviceaccount.com"}
}

func TestControlReadRejectsInvalidTargetBeforeSSH(t *testing.T) {
	for _, fault := range []string{"bucket", "project-number", "instance-id", "instance", "zone", "account", "account-project"} {
		t.Run(fault, func(t *testing.T) {
			conn, request, commands, _ := fixture(t, "wait")
			target := controlTarget()
			switch fault {
			case "bucket":
				target.Control.Bucket = "other;id"
			case "project-number":
				target.Control.ProjectNumber = "0"
			case "instance-id":
				target.InstanceID = "098765"
			case "instance":
				target.Instance = "vm;id"
			case "zone":
				target.Zone = "us-central1-a;id"
			case "account":
				target.ServiceAccount = "operator@example.invalid"
			case "account-project":
				target.ServiceAccount = "example-host@other-project.iam.gserviceaccount.com"
			}
			request.ControlRead = &target
			if session, err := Open(context.Background(), conn, request); err == nil || session != nil {
				t.Fatal("invalid preflight admitted")
			}
			select {
			case <-commands:
				t.Fatal("command dispatched with invalid preflight")
			default:
			}
		})
	}
}

func TestControlReadBindsCommandToExactTarget(t *testing.T) {
	conn, request, commands, _ := fixture(t, "wait")
	target := controlTarget()
	request.ControlRead = &target
	session, err := Open(context.Background(), conn, request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	var command string
	select {
	case command = <-commands:
	case <-time.After(5 * time.Second):
		t.Fatal("missing command")
	}
	prefix := "/usr/bin/sudo -n -- " + request.Stack + "/.release-" + request.ReleaseSHA256 + "/ctrldb-agent control-read --target "
	if !strings.HasPrefix(command, prefix) {
		t.Fatal("missing fixed preflight")
	}
	encoded, suffix, ok := strings.Cut(strings.TrimPrefix(command, prefix), " && ")
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	expected, _ := json.Marshal(target)
	if !ok || err != nil || string(raw) != string(expected) || !strings.HasPrefix(suffix, "/usr/bin/sudo -n -- /opt/ctrldb-test/") {
		t.Fatal("preflight target or command changed")
	}
	target.Control.BucketGeneration = "54321"
	request.ControlRead = &target
	changed, err := controlReadCommand(request, suffix)
	if err != nil || changed == command {
		t.Fatal("replacement target kept command identity")
	}
}

func TestControlReadAcceptsSingleCharacterInstanceName(t *testing.T) {
	target := controlTarget()
	target.Instance = "a"
	if !target.Valid() {
		t.Fatal("valid single character VM name refused")
	}
}
