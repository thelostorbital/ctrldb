// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"golang.org/x/crypto/ssh"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestProvisionApplyRefusedInUnstampedBuild(t *testing.T) {
	if liveApply == "enabled" {
		t.Skip("stamped build")
	}
	result := runCLI(t, Providers{}, fixedNow, "provision", "apply", "--state-dir", "/tmp/x", "--approval", "approval.json")
	if result.code != ExitApprovalRequired || result.stdout != "" || !strings.Contains(result.stderr, LiveApplyRefusal) {
		t.Fatalf("unstamped apply = %+v", result)
	}
}

func TestProvisionApplySplitsOnlyItsOwnFlags(t *testing.T) {
	apply, cost, ok := splitApplyArguments([]string{"--plan", "p.json", "--state-dir", "/s", "--seconds=60", "--host-runtime=/r", "--confirm-operation", "op-1", "--approval", "a.json", "--host-release-key-sha256", "abc", "--controller-public-key=/key.pub", "--controller-agent-socket", "/agent.sock"})
	if !ok || !slices.Equal(apply, []string{"--state-dir", "/s", "--host-runtime=/r", "--confirm-operation", "op-1", "--host-release-key-sha256", "abc", "--controller-public-key=/key.pub", "--controller-agent-socket", "/agent.sock"}) || !slices.Equal(cost, []string{"--plan", "p.json", "--seconds=60", "--approval", "a.json"}) {
		t.Fatal("split", apply, cost)
	}
	if _, _, ok := splitApplyArguments([]string{"--state-dir"}); ok {
		t.Fatal("missing apply flag value accepted")
	}
}

func TestProvisionApplyRequiresConfirmationRuntimeAndApproval(t *testing.T) {
	previous := liveApply
	liveApply = "enabled"
	t.Cleanup(func() { liveApply = previous })
	release := []string{"--controller-public-key", "/controller.pub", "--controller-agent-socket", "/agent.sock", "--host-bootstrap", "b", "--host-bootstrap-sha256", "x", "--host-release", "r", "--host-release-key", "k", "--host-release-key-sha256", "y"}
	for name, c := range map[string]struct {
		args []string
		code int
	}{
		"no confirmation":     {append([]string{"provision", "apply", "--state-dir", "/s", "--host-runtime", "/r", "--approval", "a"}, release...), ExitUsage},
		"no runtime":          {append([]string{"provision", "apply", "--state-dir", "/s", "--confirm-operation", "op", "--approval", "a"}, release...), ExitUsage},
		"no release":          {[]string{"provision", "apply", "--state-dir", "/s", "--host-runtime", "/r", "--confirm-operation", "op", "--approval", "a", "--controller-public-key", "/key.pub", "--controller-agent-socket", "/agent.sock"}, ExitUsage},
		"no controller key":   {append([]string{"provision", "apply", "--state-dir", "/s", "--host-runtime", "/r", "--confirm-operation", "op", "--approval", "a", "--controller-agent-socket", "/agent.sock"}, release[4:]...), ExitUsage},
		"no controller agent": {append([]string{"provision", "apply", "--state-dir", "/s", "--host-runtime", "/r", "--confirm-operation", "op", "--approval", "a", "--controller-public-key", "/key.pub"}, release[4:]...), ExitUsage},
		"no approval":         {append([]string{"provision", "apply", "--state-dir", "/s", "--host-runtime", "/r", "--confirm-operation", "op"}, release...), ExitApprovalRequired},
	} {
		if result := runCLI(t, Providers{}, fixedNow, c.args...); result.code != c.code || result.stdout != "" {
			t.Fatalf("%s = %+v", name, result)
		}
	}
}

func TestOperatorHolderPersistsPrivateWorkstationIdentity(t *testing.T) {
	home := t.TempDir()
	run := &invocation{environment: Environment{HomeDir: func() (string, error) { return home, nil }}}
	first, err := run.operatorHolder("operator@example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	second, err := run.operatorHolder("operator@example.invalid")
	if err != nil || first.WorkstationID != second.WorkstationID || first.SessionID == second.SessionID || first.PID != int64(os.Getpid()) || first.Hostname != strings.ToLower(first.Hostname) {
		t.Fatal("holder identity", first, second, err)
	}
	path := filepath.Join(home, ".config", "ctrldb", "workstation-id")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal("workstation identity not private", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := run.operatorHolder("operator@example.invalid"); err == nil {
		t.Fatal("readable workstation identity accepted")
	}
}

func TestControllerPublicPinUsesOnlyOneEd25519PublicKey(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	raw := ssh.MarshalAuthorizedKey(key)
	expected := sha256.Sum256(public)
	for name, data := range map[string][]byte{
		"valid":    raw,
		"comment":  append(append([]byte(nil), raw[:len(raw)-1]...), []byte(" operator@example.invalid\n")...),
		"multiple": append(append([]byte(nil), raw...), raw...),
		"options":  append([]byte("restrict "), raw...),
		"private":  private,
		"junk":     []byte("not a key"),
		"empty":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "controller.pub")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			pin, err := readControllerPublicPin(path)
			good := name == "valid" || name == "comment"
			if good && (err != nil || pin != hex.EncodeToString(expected[:])) {
				t.Fatal("valid public pin refused", err)
			}
			if !good && (err == nil || pin != "") {
				t.Fatal("ambiguous or private key accepted")
			}
		})
	}
}
