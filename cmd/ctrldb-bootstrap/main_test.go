// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func bootstrapFixture(t *testing.T) ([]byte, environment, []string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"ctrldb-agent": []byte("synthetic agent"), "ctrldb-run": []byte("synthetic runner")}
	var catalog bytes.Buffer
	for _, name := range []string{"ctrldb-agent", "ctrldb-run"} {
		sum := sha256.Sum256(files[name])
		_, _ = fmt.Fprintf(&catalog, "%x  %s\n", sum, name)
	}
	files["AGENT-CHECKSUMS.txt"] = catalog.Bytes()
	manifest := hostinstall.Manifest{Schema: "HostReleaseV1", Version: "0.1.1-dev", Platform: "linux/amd64"}
	names := []string{"AGENT-CHECKSUMS.txt", "ctrldb-agent", "ctrldb-run"}
	for _, name := range names {
		sum := sha256.Sum256(files[name])
		mode := uint32(0750)
		if name == "AGENT-CHECKSUMS.txt" {
			mode = 0640
		}
		manifest.Files = append(manifest.Files, hostinstall.File{Name: name, SHA256: hex.EncodeToString(sum[:]), Mode: mode})
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	files["release-manifest.json"] = data
	files["release-manifest.sig"] = signature
	names = append(names, "release-manifest.json", "release-manifest.sig")
	sort.Strings(names)
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	for _, name := range names {
		mode := int64(0640)
		if name == "ctrldb-agent" || name == "ctrldb-run" {
			mode = 0750
		}
		if err := writer.WriteHeader(&tar.Header{Name: name, Mode: mode, Typeflag: tar.TypeReg, Size: int64(len(files[name])), Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(files[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	env := environment{key: base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public})), version: "0.1.1-dev", parent: t.TempDir(), goos: "linux", arch: "amd64", uid: 0, now: func() time.Time { return time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC) }, guest: func(context.Context, guestScope) error { return nil }, hardStop: func(time.Duration) {}}
	args := []string{"install", "--approved-digest", hex.EncodeToString(digest[:]), "--stack-name", "ctrldb-example", "--operation-id", "op-0123456789abcdef", "--expires-at", "2026-09-01T00:05:00Z", "--project", "example-project", "--zone", "us-central1-a", "--instance-id", "12345"}
	return archive.Bytes(), env, args
}
func TestBootstrapCommandInstallsAndRecordsWithoutReplacing(t *testing.T) {
	data, env, args := bootstrapFixture(t)
	var output, diagnostics bytes.Buffer
	if code := run(context.Background(), args, bytes.NewReader(data), &output, &diagnostics, env); code != 0 {
		t.Fatal(diagnostics.String())
	}
	var report result
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.State != "installed" || !report.Created || !report.Activated {
		t.Fatal("installation not verified")
	}
	for _, name := range []string{".ctrldb-op-0123456789abcdef.intent.json", ".ctrldb-op-0123456789abcdef.result.json"} {
		if _, err := os.Stat(filepath.Join(env.parent, name)); err != nil {
			t.Fatal("durable record missing", err)
		}
	}
	before := snapshotBootstrapTree(t, env.parent)
	output.Reset()
	diagnostics.Reset()
	if code := run(context.Background(), args, bytes.NewReader(data), &output, &diagnostics, env); code == 0 {
		t.Fatal("repeated install accepted")
	}
	var rejected refusal
	if json.Unmarshal(output.Bytes(), &rejected) != nil || rejected.Schema != "BootstrapRefusalV1" || rejected.Reason != "existing-stack" || rejected.Operation != report.Operation || rejected.Stack != report.Stack || rejected.Digest != report.Digest || rejected.ExpiresAt != report.ExpiresAt {
		t.Fatal("replay refusal was not scoped to the verified request")
	}
	after := snapshotBootstrapTree(t, env.parent)
	if len(before) != len(after) {
		t.Fatal("replay changed tree membership")
	}
	for name, original := range before {
		actual, ok := after[name]
		if !ok || !os.SameFile(original.info, actual.info) || original.info.Mode() != actual.info.Mode() || !original.info.ModTime().Equal(actual.info.ModTime()) || original.content != actual.content {
			t.Fatal("replay changed original filesystem entry", name)
		}
	}
	installed, err := os.ReadFile(filepath.Join(env.parent, "ctrldb-example", "bin", "ctrldb-agent"))
	if err != nil || string(installed) != "synthetic agent" {
		t.Fatal("installed payload changed")
	}
}
func TestBootstrapRefusalsHaveNoFilesystemEffects(t *testing.T) {
	for name, change := range map[string]func(*environment, []string, []byte){
		"expired":          func(_ *environment, a []string, _ []byte) { a[8] = "2026-08-31T23:59:00Z" },
		"overlong expiry":  func(_ *environment, a []string, _ []byte) { a[8] = "2026-09-01T01:00:00Z" },
		"ambiguous expiry": func(_ *environment, a []string, _ []byte) { a[8] = "2026-09-01T00:05:00+00:00" },
		"no key":           func(e *environment, _ []string, _ []byte) { e.key = "" },
		"wrong version":    func(e *environment, _ []string, _ []byte) { e.version = "0.1.2" },
		"unprivileged":     func(e *environment, _ []string, _ []byte) { e.uid = 1000 },
		"wrong platform":   func(e *environment, _ []string, _ []byte) { e.goos = "darwin" },
		"wrong digest": func(_ *environment, a []string, _ []byte) {
			a[2] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		},
		"path escape":      func(_ *environment, a []string, _ []byte) { a[4] = "../escape" },
		"tampered archive": func(_ *environment, _ []string, d []byte) { d[0] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			data, env, args := bootstrapFixture(t)
			change(&env, args, data)
			var out, diagnostics bytes.Buffer
			if run(context.Background(), args, bytes.NewReader(data), &out, &diagnostics, env) == 0 {
				t.Fatal("unsafe request accepted")
			}
			entries, err := os.ReadDir(env.parent)
			if err != nil || len(entries) != 0 {
				t.Fatal("refusal changed filesystem")
			}
		})
	}
}
func TestBootstrapVerifyIsReadOnly(t *testing.T) {
	data, env, args := bootstrapFixture(t)
	args = args[:9]
	args[0] = "verify"
	env.uid = 1000
	env.goos = "darwin"
	var out, diagnostics bytes.Buffer
	if run(context.Background(), args, bytes.NewReader(data), &out, &diagnostics, env) != 0 {
		t.Fatal(diagnostics.String())
	}
	entries, err := os.ReadDir(env.parent)
	if err != nil || len(entries) != 0 {
		t.Fatal("verify changed filesystem")
	}
}

type blockingInput struct {
	file    *os.File
	started chan struct{}
	once    sync.Once
}

func (b *blockingInput) Read(data []byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	return b.file.Read(data)
}
func (b *blockingInput) Close() error { return b.file.Close() }
func TestBootstrapCancellationUnblocksStalledInput(t *testing.T) {
	_, env, args := bootstrapFixture(t)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Close(); _ = writer.Close() }()
	input := &blockingInput{file: reader, started: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { var out, diagnostics bytes.Buffer; done <- run(ctx, args, input, &out, &diagnostics, env) }()
	select {
	case <-input.started:
	case <-time.After(3 * time.Second):
		t.Fatal("bootstrap did not start reading")
	}
	cancel()
	select {
	case code := <-done:
		if code == 0 {
			t.Fatal("canceled bootstrap succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("bootstrap remained blocked on stdin")
	}
	entries, err := os.ReadDir(env.parent)
	if err != nil || len(entries) != 0 {
		t.Fatal("canceled input changed filesystem")
	}
}

type bootstrapTreeEntry struct {
	info    fs.FileInfo
	content string
}

func snapshotBootstrapTree(t *testing.T, root string) map[string]bootstrapTreeEntry {
	t.Helper()
	entries := make(map[string]bootstrapTreeEntry)
	err := filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		var content string
		if info.Mode().IsRegular() {
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			content = string(data)
		} else if info.Mode()&os.ModeSymlink != 0 {
			content, err = os.Readlink(path)
			if err != nil {
				return err
			}
		}
		entries[path] = bootstrapTreeEntry{info, content}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

type countingInput struct {
	reader io.Reader
	reads  int
}

func (c *countingInput) Read(p []byte) (int, error) { c.reads++; return c.reader.Read(p) }

// The receiver checks the reviewed VM, and the exact control-object read when
// requested, before reading any archive byte, and arms the expiry stop first.
func TestBootstrapBindsReviewedGuestBeforeReadingArchive(t *testing.T) {
	target := hostoperation.ControlReadTarget{Control: hostlock.Target{Project: "example-project", ProjectNumber: "123456789", Environment: "example", Bucket: "example-control", BucketGeneration: "12345", BucketCreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}, InstanceID: "12345", Instance: "example-vm", Zone: "us-central1-a", ServiceAccount: "example-host@example-project.iam.gserviceaccount.com"}
	encoded, err := hostoperation.EncodeControlReadTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "guest refused", "no guest", "no stop", "bad control", "missing control value", "wrong flag", "extra"} {
		t.Run(fault, func(t *testing.T) {
			data, env, args := bootstrapFixture(t)
			args = append(args, "--control-read", encoded)
			var seen []guestScope
			var stop time.Duration
			env.guest = func(_ context.Context, scope guestScope) error {
				seen = append(seen, scope)
				if fault == "guest refused" {
					return errors.New("foreign VM")
				}
				return nil
			}
			env.hardStop = func(d time.Duration) { stop = d }
			switch fault {
			case "no guest":
				env.guest = nil
			case "no stop":
				env.hardStop = nil
			case "bad control":
				args[16] = base64.StdEncoding.EncodeToString([]byte(`{"control":{}}`))
			case "missing control value":
				args = args[:16]
			case "wrong flag":
				args[13] = "--instance"
			case "extra":
				args = append(args, "extra")
			}
			input := &countingInput{reader: bytes.NewReader(data)}
			var out, diagnostics bytes.Buffer
			code := run(context.Background(), args, input, &out, &diagnostics, env)
			if fault == "none" {
				if code != 0 || len(seen) != 1 || seen[0].project != "example-project" || seen[0].zone != "us-central1-a" || seen[0].instanceID != "12345" || seen[0].control == nil || *seen[0].control != target || stop != 5*time.Minute {
					t.Fatal("reviewed guest scope not bound", code, diagnostics.String(), seen, stop)
				}
				return
			}
			if code == 0 || input.reads != 0 || out.Len() != 0 {
				t.Fatal("refused guest scope read the archive or reported a result")
			}
			if entries, err := os.ReadDir(env.parent); err != nil || len(entries) != 0 {
				t.Fatal("refusal changed filesystem")
			}
		})
	}
}
