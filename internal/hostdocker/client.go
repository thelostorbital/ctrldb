// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package hostdocker accesses the local Docker Engine over one pinned Unix
// connection. Mutations additionally require explicit durable operation authority.
package hostdocker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostpeer"
)

const api = "/v1.52"
const responseLimit = 1 << 20
const requestTimeout = 10 * time.Second

// verificationTimeout bounds local authority and original-host integrity checks.
// These may hash the pinned runtime and probe TLS before an API dispatch. The
// backend HTTP client still bounds the actual provider request to requestTimeout.
// Parent cancellation and the approved job deadline always take precedence.
const verificationTimeout = 2 * time.Minute

var errEngine = errors.New("docker engine response unavailable or invalid; investigate before continuing")

// ErrAbsent is a read observation, not proof of creation custody or permission
// to close an operation. A failed script may have changed database state.
var ErrAbsent = errors.New("exact container ID absent on the connected Docker Engine")

var fullID = regexp.MustCompile(`^[0-9a-f]{64}$`)
var engineID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:-]{7,127}$`)

// Client cannot reconnect: a daemon restart, socket replacement, transport
// error, cancellation, or malformed response requires fresh discovery. The
// daemon's persistent ID alone is not proof of the same running incarnation.
type Client struct {
	gateway          *JobGateway
	http             *http.Client
	transport        *http.Transport
	conn             net.Conn
	gate             chan struct{}
	closeOnce        *sync.Once
	done             chan struct{}
	daemonID         string
	peer             hostpeer.Credentials
	gatewayBound     *atomic.Bool
	pullAttempted    *atomic.Uint32
	serviceAttempted *atomic.Bool
}

// Open authenticates the connected root-owned peer before any HTTP request.
// expectedPID must come from a separately verified live daemon or gateway
// invocation. Peer credentials alone are not process-incarnation or exclusivity
// proof. This host boundary supports only root on Linux amd64.
func Open(ctx context.Context, socket string, expectedPID uint32) (*Client, error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return nil, errEngine
	}
	return open(ctx, socket, expectedPID, hostpeer.Read)
}

// The private reader seam permits synthetic transport tests on operator OSes;
// production callers cannot replace the kernel credential reader.
func open(ctx context.Context, socket string, expectedPID uint32, readPeer func(*net.UnixConn) (hostpeer.Credentials, error)) (*Client, error) {
	if ctx == nil || readPeer == nil || expectedPID <= 1 || expectedPID > 0x7fffffff || !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || strings.ContainsAny(socket, "\x00\r\n") {
		return nil, errEngine
	}

	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, errEngine
	}
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return nil, errEngine
	}
	peer, err := readPeer(unixConn)
	if err != nil || peer.PID != expectedPID || peer.UID != 0 || peer.GID != 0 || ctx.Err() != nil {
		_ = conn.Close()
		return nil, errEngine
	}
	c := &Client{conn: conn, gate: make(chan struct{}, 1), done: make(chan struct{}), peer: peer, closeOnce: new(sync.Once), gatewayBound: new(atomic.Bool), pullAttempted: new(atomic.Uint32), serviceAttempted: new(atomic.Bool)}
	var dialMu sync.Mutex
	dialed := false
	c.transport = &http.Transport{
		MaxResponseHeaderBytes: 16 << 10, MaxConnsPerHost: 1,
		MaxIdleConns: 1, MaxIdleConnsPerHost: 1,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dialMu.Lock()
			defer dialMu.Unlock()
			if dialed {
				return nil, errEngine
			}
			dialed = true
			return conn, nil
		},
	}
	c.http = &http.Client{Transport: c.transport, Timeout: requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errEngine }}
	if err := c.discover(ctx); err != nil {
		c.Close()
		return nil, errEngine
	}
	return c, nil
}

// PeerPID is the kernel-authenticated original peer of this pinned connection.
// It is not fresh proof of a live process or permission to mutate it.
func (c *Client) PeerPID() uint32 {
	if c == nil {
		return 0
	}
	return c.peer.PID
}

// Close closes only the observation connection. It does not stop a container.
func (c *Client) Close() {
	if c == nil || c.done == nil {
		return
	}
	c.closeOnce.Do(func() {
		close(c.done)
		if c.gateway != nil {
			c.gateway.Close()
		} else {
			_ = c.conn.Close()
			c.transport.CloseIdleConnections()
		}
	})
}

func (c *Client) discover(ctx context.Context) error {
	data, err := c.get(ctx, "/version")
	if err != nil {
		return err
	}
	version, err := object(data, versionKeys)
	if err != nil {
		return err
	}
	var newest, oldest, osName, arch string
	if field(version, "ApiVersion", &newest) != nil || field(version, "MinAPIVersion", &oldest) != nil ||
		field(version, "Os", &osName) != nil || field(version, "Arch", &arch) != nil ||
		!supportsAPI(oldest, newest) || osName != "linux" || arch != "amd64" {
		return errEngine
	}
	data, err = c.get(ctx, api+"/info")
	if err != nil {
		return err
	}
	info, err := object(data, infoKeys)
	if err != nil || field(info, "ID", &c.daemonID) != nil || !engineID.MatchString(c.daemonID) {
		return errEngine
	}
	return nil
}

func supportsAPI(oldest, newest string) bool {
	parse := func(value string) (int, bool) {
		parts := strings.Split(value, ".")
		if len(parts) != 2 || parts[0] != "1" {
			return 0, false
		}
		n, err := strconv.Atoi(parts[1])
		return n, err == nil && n >= 0 && strconv.Itoa(n) == parts[1]
	}
	min, validMin := parse(oldest)
	max, validMax := parse(newest)
	return validMin && validMax && min <= 52 && max >= 52
}

func (c *Client) get(ctx context.Context, path string) ([]byte, error) {
	return c.exchange(ctx, http.MethodGet, path, nil, http.StatusOK, nil)
}

func (c *Client) exchange(ctx context.Context, method, path string, body []byte, status int, before func(context.Context) error) ([]byte, error) {
	return c.exchangeResponse(ctx, method, path, body, status, before, false, responseLimit)
}

func (c *Client) exchangeResponse(ctx context.Context, method, path string, body []byte, status int, before func(context.Context) error, binary bool, limit int) ([]byte, error) {
	if c == nil || c.done == nil || ctx == nil {
		return nil, errEngine
	}
	budget := requestTimeout
	if before != nil || c.gateway != nil {
		budget = verificationTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	select {
	case c.gate <- struct{}{}:
		defer func() { <-c.gate }()
	case <-ctx.Done():
		return nil, errEngine
	case <-c.done:
		return nil, errEngine
	}
	select {
	case <-c.done:
		return nil, errEngine
	default:
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://docker"+path, bytes.NewReader(body))
	if err != nil {
		return nil, errEngine
	}
	request.Header.Set("Accept", "application/json")
	if binary {
		request.Header.Set("Accept", "application/vnd.docker.multiplexed-stream")
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if before != nil {
		if err := before(ctx); err != nil {
			return nil, errEngine
		}
	}
	if ctx.Err() != nil {
		return nil, errEngine
	}
	response, err := c.http.Do(request)
	if err != nil {
		c.Close()
		return nil, errEngine
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil || len(data) > limit || response.Close {
		c.Close()
		return nil, errEngine
	}
	if method == http.MethodGet && response.StatusCode == http.StatusNotFound && strings.HasPrefix(path, api+"/containers/") {
		failure, decodeErr := object(data, "message")
		var message string
		if response.Header.Get("Content-Type") != "application/json" || decodeErr != nil || field(failure, "message", &message) != nil || message == "" {
			c.Close()
			return nil, errEngine
		}
		return nil, ErrAbsent
	}
	if response.StatusCode == http.StatusNoContent && status == http.StatusNoContent && len(data) == 0 {
		return nil, nil
	}
	media := response.Header.Get("Content-Type")
	if binary && response.StatusCode == status && (media == "" || media == "application/octet-stream" || media == "application/vnd.docker.raw-stream" || media == "application/vnd.docker.multiplexed-stream") {
		return data, nil
	}
	if response.StatusCode != status || response.Header.Get("Content-Type") != "application/json" || binary {
		c.Close()
		return nil, errEngine
	}
	return data, nil
}
