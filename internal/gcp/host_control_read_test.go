// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"golang.org/x/crypto/ssh"
)

type controlReadEnvironmentFixture struct {
	hostStageEnvironment
	target *hosttransport.ControlReadTarget
}

func (e controlReadEnvironmentFixture) stageRevalidate(context.Context, *deploymentHostInstaller) (time.Time, error) {
	return time.Now().UTC().Add(time.Minute), nil
}
func (e controlReadEnvironmentFixture) stageControlRead(*deploymentHostInstaller) (*hosttransport.ControlReadTarget, error) {
	return e.target, nil
}

func TestHostControlReadTargetCannotBeOmittedOrChangedAfterSigning(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	target := hosttransport.ControlReadTarget{InstanceID: "12345"}
	for _, fault := range []string{"unchanged", "omitted", "changed", "restore", "restore-injected"} {
		t.Run(fault, func(t *testing.T) {
			expected, actual := &target, &target
			changed := target
			switch fault {
			case "omitted":
				actual = nil
			case "changed":
				changed.InstanceID = "54321"
				actual = &changed
			case "restore":
				expected, actual = nil, nil
			case "restore-injected":
				expected = nil
			}
			stage := &deploymentHostInstaller{env: controlReadEnvironmentFixture{target: expected}}
			stage.request.SSH = hosttransport.Request{Signer: signer, ControlRead: actual}
			_, err := stage.revalidateUntil(context.Background())
			if (err == nil) != (fault == "unchanged" || fault == "restore") {
				t.Fatal("wrong target revalidation", err)
			}
		})
	}
}
