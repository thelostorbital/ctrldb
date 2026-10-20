// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestCompletedMaintenanceFenceCannotSelectItsOwnEnrollment(t *testing.T) {
	s, _, now := completedResumeFixture(t)
	if _, err := verifyCompletedMaintenanceResume(context.Background(), s.journal, s.history, s.expected, now); err != nil {
		t.Fatal("valid semantic completion fixture", err)
	}
	for _, identity := range [][]string{
		nil, {""}, {"foreign"}, {strings.Repeat("f", 64)}, {s.history.seal.AuthorizationSHA256},
		{s.history.seal.AuthorizationSHA256, s.history.seal.AuthorizationSHA256},
	} {
		if noMaintenanceFence(s.root, identity...) {
			t.Fatal("completion data selected enrollment identity", identity)
		}
	}
	// Adding an arbitrary key file cannot make this unsigned fixture into the
	// originally enrolled, signed and activated environment.
	if s.root.WriteFile("controller-session.pub", []byte(strings.Repeat("k", 32)), 0600) != nil {
		t.Fatal("key fixture")
	}
	if noMaintenanceFence(s.root, s.history.seal.AuthorizationSHA256) {
		t.Fatal("local self-selected key admitted")
	}
}

func TestCompletedMaintenanceFenceRejectsOrphansWithExpectedIdentity(t *testing.T) {
	for _, form := range []string{"empty", "file", "symlink", "dangling"} {
		t.Run(form, func(t *testing.T) {
			root, _ := bootFilesFixture(t)
			switch form {
			case "empty":
				if root.Mkdir(maintenanceResumeDirectory, 0700) != nil {
					t.Fatal("directory")
				}
			case "file":
				if root.WriteFile(maintenanceResumeDirectory, []byte("{}"), 0600) != nil {
					t.Fatal("file")
				}
			case "symlink", "dangling":
				if form == "symlink" && root.Mkdir("saved", 0700) != nil {
					t.Fatal("target")
				}
				if root.Symlink("saved", maintenanceResumeDirectory) != nil {
					t.Fatal("symlink")
				}
			}
			if noMaintenanceFence(root, strings.Repeat("a", 64)) {
				t.Fatal("expected digest released an orphaned resume fence")
			}
		})
	}
}

func TestCompletedMaintenanceStoppedBootDoesNotAdoptLaterPartialBoot(t *testing.T) {
	root, journal, files, authorization := bootJournalFixture(t)
	recordCompletedBootFixture(t, journal, files, authorization)
	history := &maintenanceResumeHistory{seal: maintenanceStopSeal{StoppedBootID: priorBootID,
		AuthorizationSHA256: authorization, EngineSHA256: files.SHA256(), RecordedAt: time.Now().UTC()}}
	activation := activationHistory{bootID: nextBootID}
	if !completedMaintenanceStoppedBoot(root, activation, history, authorization, files) {
		t.Fatal("original complete stopped boot refused")
	}
	parent, err := openBootRuns(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = parent.Close() }()
	if parent.Mkdir("33333333-3333-3333-3333-333333333333", 0700) != nil {
		t.Fatal("later native boot fixture")
	}
	if !completedMaintenanceStoppedBoot(root, activation, history, authorization, files) {
		t.Fatal("later startup invalidated earlier verified maintenance")
	}
	if completedMaintenanceStoppedBoot(root, activation, history, strings.Repeat("b", 64), files) {
		t.Fatal("foreign enrollment digest accepted")
	}
	if journal.child.Remove(bootStepName(12)) != nil {
		t.Fatal("remove original complete record")
	}
	if completedMaintenanceStoppedBoot(root, activation, history, authorization, files) {
		t.Fatal("partial original boot accepted")
	}
}
