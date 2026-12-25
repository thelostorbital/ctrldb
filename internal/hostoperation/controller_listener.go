// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/hostpeer"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// ControllerListener owns only a local transport endpoint, never execution
// authority. Close preserves its socket and records for explicit investigation.
// One AcceptRunner attempt is permitted; an ambiguous attempt is not retried.
type ControllerListener struct {
	listener          *net.UnixListener
	root              *os.Root
	directory, socket os.FileInfo
	ctx               context.Context
	cancel            context.CancelFunc
	attempted         atomic.Bool
	records           map[string]enrollmentFileRecord
}

func (v ValidatedRunnerInput) ListenController(ctx context.Context, root *os.Root, releaseKey []byte, version, pin string) (*ControllerListener, error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || root == nil || root.Name() != v.StackDirectory() {
		return nil, errControllerChannel
	}
	client := metadataClient()
	defer client.CloseIdleConnections()
	return v.listenController(ctx, root, releaseKey, version, pin, client)
}
func (v ValidatedRunnerInput) listenController(parent context.Context, root *os.Root, releaseKey []byte, version, pin string, client *http.Client) (*ControllerListener, error) {
	if parent == nil || parent.Err() != nil || root == nil || len(v.data) == 0 {
		return nil, errControllerChannel
	}
	directory, err := root.Stat(".")
	if err != nil || !directory.IsDir() || directory.Mode().Perm() != 0700 || !hostfs.RootOwnedByCurrentUser(root) {
		return nil, errControllerChannel
	}
	ctx, cancel := context.WithDeadline(parent, v.input.Request.ExpiresAt)
	endpoint := &ControllerListener{root: root, directory: directory, ctx: ctx, cancel: cancel, records: map[string]enrollmentFileRecord{}}
	good := false
	defer func() {
		if !good {
			endpoint.Close()
		}
	}()
	if endpoint.checkDirectory() != nil {
		return nil, errControllerChannel
	}
	input, err := readEnrollmentFile(root, "operation-input.json", 2<<20)
	if err != nil || !bytes.Equal(input, v.data) {
		return nil, errControllerChannel
	}
	key, err := readEnrollmentFile(root, "controller-session.pub", 32)
	sum := sha256.Sum256(key)
	if err != nil || len(key) != 32 || hex.EncodeToString(sum[:]) != pin {
		return nil, errControllerChannel
	}
	intent, err := readEnrollmentFile(root, "controller-enrollment.intent.json", 4096)
	if err != nil {
		return nil, errControllerChannel
	}
	result, err := readEnrollmentFile(root, "controller-enrollment.result.json", 4096)
	if err != nil || v.VerifyEnrollment(intent, result, pin, walltime.Now()) != nil {
		return nil, errControllerChannel
	}
	bundle, err := hostinstall.Inspect(ctx, root, releaseKey)
	if err != nil || bundle.Version() != version || bundle.Digest() != v.BundleSHA256() || verifyHostIdentity(ctx, client, v.input.Request) != nil {
		return nil, errControllerChannel
	}
	for _, name := range []string{claimName, "controller.sock", "controller-listener.intent.json", "controller-listener.result.json"} {
		if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return nil, errControllerChannel
		}
	}
	inputSum := sha256.Sum256(v.data)
	record := SessionEnrollmentReceipt{"HostControllerListenerIntentV1", v.input.Request.OperationID, pin, hex.EncodeToString(inputSum[:]), v.BundleSHA256(), walltime.Now(), v.input.Request.ExpiresAt}
	raw, err := json.Marshal(record)
	if err != nil || endpoint.checkDirectory() != nil || endpoint.record("controller-listener.intent.json", raw) != nil {
		return nil, errControllerChannel
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(root.Name(), "controller.sock"), Net: "unix"})
	if err != nil {
		return nil, errControllerChannel
	}
	listener.SetUnlinkOnClose(false)
	endpoint.listener = listener
	socket, err := root.Lstat("controller.sock")
	if err != nil || socket.Mode().Type() != os.ModeSocket || endpoint.checkDirectory() != nil {
		return nil, errControllerChannel
	}
	endpoint.socket = socket
	// The root-only directory plus the create-only intent excludes cooperating
	// creators. Retain the original socket identity through permission setup.
	if root.Chmod("controller.sock", 0600) != nil || endpoint.check() != nil || syncRoot(root) != nil {
		return nil, errControllerChannel
	}
	record.Schema = "HostControllerListenerResultV1"
	record.RecordedAt = walltime.Now()
	raw, err = json.Marshal(record)
	if err != nil || endpoint.check() != nil || endpoint.record("controller-listener.result.json", raw) != nil {
		return nil, errControllerChannel
	}
	good = true
	go func() { <-ctx.Done(); _ = listener.Close() }()
	return endpoint, nil
}
func (l *ControllerListener) checkDirectory() error {
	if l == nil || l.ctx == nil || l.root == nil || l.directory == nil || l.ctx.Err() != nil {
		return errControllerChannel
	}
	named, err := os.Lstat(l.root.Name())
	if err != nil || !os.SameFile(l.directory, named) || !named.IsDir() || named.Mode().Perm() != 0700 {
		return errControllerChannel
	}
	return nil
}
func (l *ControllerListener) check() error {
	if l.checkDirectory() != nil || l.socket == nil {
		return errControllerChannel
	}
	current, err := l.root.Lstat("controller.sock")
	if err != nil || !os.SameFile(l.socket, current) || current.Mode().Type() != os.ModeSocket || current.Mode().Perm() != 0600 {
		return errControllerChannel
	}
	for name, record := range l.records {
		identity, err := l.root.Lstat(name)
		if err != nil || !os.SameFile(record.identity, identity) {
			return errControllerChannel
		}
		data, err := readEnrollmentFile(l.root, name, 4096)
		if err != nil || !bytes.Equal(data, record.data) {
			return errControllerChannel
		}
	}
	return nil
}
func (l *ControllerListener) record(name string, data []byte) error {
	identity, err := writeEnrollmentFileIdentity(l.root, name, data)
	if err != nil {
		return errControllerChannel
	}
	l.records[name] = enrollmentFileRecord{bytes.Clone(data), identity}
	return nil
}

// expectedPID must come from the original verified systemd start receipt.
// A matching PID is a local peer binding, not a replacement for signed admission.
func (l *ControllerListener) AcceptRunner(ctx context.Context, expectedPID uint32) (net.Conn, error) {
	return l.acceptRunner(ctx, expectedPID, hostpeer.Read)
}
func (l *ControllerListener) acceptRunner(parent context.Context, pid uint32, peer func(*net.UnixConn) (hostpeer.Credentials, error)) (net.Conn, error) {
	if l == nil || parent == nil || parent.Err() != nil || pid <= 1 || peer == nil || !l.attempted.CompareAndSwap(false, true) {
		return nil, errControllerChannel
	}
	if l.check() != nil {
		return nil, errControllerChannel
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = l.listener.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if l.listener.SetDeadline(deadline) != nil {
		return nil, errControllerChannel
	}
	conn, err := l.listener.AcceptUnix()
	if err != nil {
		return nil, errControllerChannel
	}
	value, err := peer(conn)
	if err != nil || value.PID != pid || value.UID != 0 || value.GID != 0 || ctx.Err() != nil || l.check() != nil {
		_ = conn.Close()
		return nil, errControllerChannel
	}
	_ = l.listener.Close()
	context.AfterFunc(l.ctx, func() { _ = conn.Close() })
	return conn, nil
}
func (l *ControllerListener) Close() {
	if l != nil {
		if l.cancel != nil {
			l.cancel()
		}
		if l.listener != nil {
			_ = l.listener.Close()
		}
	}
}
func readEnrollmentFile(root *os.Root, name string, limit int64) ([]byte, error) {
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm() != 0600 || before.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || before.Size() <= 0 || before.Size() > limit {
		return nil, errEnrollment
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, errEnrollment
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) || !hostfs.OwnedByCurrentUser(file) {
		return nil, errEnrollment
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) != before.Size() {
		return nil, errEnrollment
	}
	after, err := root.Lstat(name)
	if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return nil, errEnrollment
	}
	return raw, nil
}
