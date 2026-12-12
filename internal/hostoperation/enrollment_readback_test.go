// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadEnrollmentReportsExactBytesAndRefusesUnsafeFiles(t *testing.T) {
	payload := map[string][]byte{"controller-session.pub": bytes.Repeat([]byte("k"), 32), "operation-input.json": []byte("synthetic runner"),
		"controller-enrollment.intent.json": []byte("synthetic intent"), "controller-enrollment.result.json": []byte("synthetic result")}
	for _, fault := range []string{"valid", "key", "input", "result", "missing", "mode", "symlink", "directory", "hardlink", "oversized", "stack-mode", "stack-symlink", "path", "bad-digest", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			dir := t.TempDir()
			stack := filepath.Join(dir, "ctrldb-test")
			if err := os.Mkdir(stack, 0700); err != nil {
				t.Fatal(err)
			}
			for name, data := range payload {
				if err := os.WriteFile(filepath.Join(stack, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			name, key, input, result := "ctrldb-test", enrollmentDigest(payload["controller-session.pub"]), enrollmentDigest(payload["operation-input.json"]), enrollmentDigest(payload["controller-enrollment.result.json"])
			keyPath := filepath.Join(stack, "controller-session.pub")
			ctx := context.Background()
			switch fault {
			case "key":
				_ = os.WriteFile(keyPath, bytes.Repeat([]byte("x"), 32), 0600)
			case "input":
				_ = os.WriteFile(filepath.Join(stack, "operation-input.json"), []byte("changed"), 0600)
			case "result":
				_ = os.WriteFile(filepath.Join(stack, "controller-enrollment.result.json"), []byte("changed"), 0600)
			case "missing":
				_ = os.Remove(keyPath)
			case "mode":
				_ = os.Chmod(keyPath, 0644)
			case "symlink":
				_ = os.Remove(keyPath)
				_ = os.Symlink("operation-input.json", keyPath)
			case "directory":
				_ = os.Remove(keyPath)
				_ = os.Mkdir(keyPath, 0700)
			case "hardlink":
				_ = os.Link(keyPath, filepath.Join(stack, "other-key"))
			case "oversized":
				_ = os.WriteFile(filepath.Join(stack, "controller-enrollment.intent.json"), bytes.Repeat([]byte("x"), 4097), 0600)
			case "stack-mode":
				_ = os.Chmod(stack, 0755)
			case "stack-symlink":
				_ = os.Rename(stack, filepath.Join(dir, "other"))
				_ = os.Symlink("other", stack)
			case "path":
				name = "../ctrldb-test"
			case "bad-digest":
				key = strings.ToUpper(key)
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			parent, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = parent.Close() }()
			got, err := ReadEnrollment(ctx, parent, name, key, input, result)
			if fault != "valid" {
				if err == nil || got.Schema != "" || got.Intent != nil || got.Result != nil {
					t.Fatal("unsafe enrollment readback accepted")
				}
				return
			}
			if err != nil || got.Schema != "HostEnrollmentVerificationV1" || got.SessionKeySHA256 != key || got.InputSHA256 != input || !bytes.Equal(got.Intent, payload["controller-enrollment.intent.json"]) || !bytes.Equal(got.Result, payload["controller-enrollment.result.json"]) {
				t.Fatal("exact enrollment readback refused", err)
			}
			encoded, _ := json.Marshal(got)
			if !strings.HasPrefix(string(encoded), `{"Schema":"HostEnrollmentVerificationV1","SessionKeySHA256":"`) {
				t.Fatal("enrollment wire format changed")
			}
		})
	}
}
