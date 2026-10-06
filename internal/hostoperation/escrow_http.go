// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Host-written secrets: the four escrow sinks, application URI secrets and
// the environment CA secret. Each parent still comes only from a signed,
// manifest-derived configuration.
var escrowSecretPattern = regexp.MustCompile(`^ctrldb-[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?-(?:escrow-(?:root|pbm|keyfile|cakey)|app-[a-z][a-z0-9-]{0,29}[a-z0-9]|mongodb-ca)$`)

func validEscrowParent(parent, number string) bool {
	parts := strings.Split(parent, "/")
	n, err := strconv.ParseUint(number, 10, 64)
	return len(parts) == 4 && parts[0] == "projects" && projectPattern.MatchString(parts[1]) && parts[2] == "secrets" && escrowSecretPattern.MatchString(parts[3]) && err == nil && n > 0 && strconv.FormatUint(n, 10) == number
}

type escrowToken struct {
	value   string
	expires time.Time
}

type EscrowVersionWrite struct {
	Key     string    `json:"key"`
	Version string    `json:"version"`
	SHA256  string    `json:"sha256"`
	AddedAt time.Time `json:"addedAt"`
	Etag    string    `json:"etag"`
}

func escrowAPIClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{
		DialContext:     (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 5 * time.Second,
		DisableKeepAlives: true, DisableCompression: true, ResponseHeaderTimeout: 15 * time.Second, MaxResponseHeaderBytes: 8192,
	}}
}

func readEscrowToken(ctx context.Context, client *http.Client, writer, projectNumber string) (escrowToken, error) {
	if ctx == nil || client == nil || ctx.Err() != nil {
		return escrowToken{}, errEscrow
	}
	// Metadata is fixed link-local, with no proxies or redirects. Authenticate
	// the exact attached service account rather than accepting 'default'.
	number, err := metadataValue(ctx, client, "project/numeric-project-id")
	if err != nil || number != projectNumber {
		return escrowToken{}, errEscrow
	}
	email, err := metadataValue(ctx, client, "instance/service-accounts/"+writer+"/email")
	if err != nil || email != writer {
		return escrowToken{}, errEscrow
	}
	scopes, err := metadataValueBounded(ctx, client, "instance/service-accounts/"+writer+"/scopes", 4096)
	if err != nil || strings.TrimSuffix(scopes, "\n") != "https://www.googleapis.com/auth/cloud-platform" {
		return escrowToken{}, errEscrow
	}
	acquired := time.Now().UTC()
	raw, err := metadataValueBounded(ctx, client, "instance/service-accounts/"+writer+"/token", 32<<10)
	if err != nil {
		return escrowToken{}, errEscrow
	}
	var wire struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		TokenType   string `json:"token_type"`
	}
	if !escrowDecode([]byte(raw), &wire, "access_token expires_in token_type") || wire.TokenType != "Bearer" || wire.ExpiresIn < 60 || wire.ExpiresIn > 3600 || len(wire.AccessToken) < 20 || len(wire.AccessToken) > 16<<10 {
		return escrowToken{}, errEscrow
	}
	for _, b := range []byte(wire.AccessToken) {
		if b < 33 || b > 126 {
			return escrowToken{}, errEscrow
		}
	}
	return escrowToken{wire.AccessToken, acquired.Add(time.Duration(wire.ExpiresIn) * time.Second)}, nil
}

// A synchronized body lets cancellation close and erase encoded payload bytes
// safely even when net/http finishes an upload goroutine after Do returns.
// Closures keep payload bytes out of accidental struct diagnostics.
type escrowBody struct {
	read  func([]byte) (int, error)
	close func() error
}

func (b escrowBody) Read(p []byte) (int, error) { return b.read(p) }
func (b escrowBody) Close() error               { return b.close() }
func newEscrowBody(data []byte) io.ReadCloser {
	var mu sync.Mutex
	offset := 0
	return escrowBody{read: func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		if offset == len(data) {
			return 0, io.EOF
		}
		n := copy(p, data[offset:])
		offset += n
		return n, nil
	}, close: func() error {
		mu.Lock()
		defer mu.Unlock()
		clear(data)
		data = nil
		offset = 0
		return nil
	}}
}

// addEscrowVersion performs exactly one POST to Google's fixed TLS endpoint.
// No endpoint override, automatic refresh, redirect, retry or value read exists.
func addEscrowVersion(ctx context.Context, client *http.Client, parent, projectNumber string, regions []string, token escrowToken, value []byte, after time.Time) (EscrowVersionWrite, error) {
	if ctx == nil || ctx.Err() != nil || client == nil || !validEscrowParent(parent, projectNumber) || len(regions) == 0 || len(value) == 0 || len(value) > 16<<10 || !time.Now().UTC().Add(30*time.Second).Before(token.expires) {
		return EscrowVersionWrite{}, errEscrow
	}
	payload := struct {
		Payload struct {
			Data   []byte `json:"data"`
			CRC32C string `json:"dataCrc32c"`
		} `json:"payload"`
	}{}
	payload.Payload.Data = value
	payload.Payload.CRC32C = strconv.FormatUint(uint64(crc32.Checksum(value, crc32.MakeTable(crc32.Castagnoli))), 10)
	data, err := json.Marshal(payload)
	if err != nil {
		return EscrowVersionWrite{}, errEscrow
	}
	body := newEscrowBody(data)
	defer func() { _ = body.Close() }()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://secretmanager.googleapis.com/v1/"+parent+":addVersion", body)
	if err != nil {
		return EscrowVersionWrite{}, errEscrow
	}
	req.ContentLength = int64(len(data))
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token.value)
	response, err := client.Do(req)
	if err != nil {
		return EscrowVersionWrite{}, errEscrow
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Encoding") != "" {
		return EscrowVersionWrite{}, errEscrow
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 32<<10+1))
	if err != nil || len(raw) > 32<<10 || response.Body.Close() != nil {
		return EscrowVersionWrite{}, errEscrow
	}
	// A complete valid provider response is evidence even if the operation's
	// context expires now. Persist it before checking authority to continue.
	return parseEscrowAddedVersion(raw, parent, projectNumber, regions, after, time.Now().UTC())
}

func parseEscrowAddedVersion(raw []byte, parent, projectNumber string, regions []string, after, now time.Time) (EscrowVersionWrite, error) {
	var wire struct {
		Name        string    `json:"name"`
		Created     time.Time `json:"createTime"`
		State       string    `json:"state"`
		Etag        string    `json:"etag"`
		Checksum    bool      `json:"clientSpecifiedPayloadChecksum"`
		Replication struct {
			UserManaged struct {
				Replicas []struct {
					Location string `json:"location"`
				} `json:"replicas"`
			} `json:"userManaged"`
		} `json:"replicationStatus"`
	}
	if !escrowDecode(raw, &wire, "name createTime state etag clientSpecifiedPayloadChecksum replicationStatus userManaged replicas location") || after.IsZero() || now.IsZero() || wire.Created.IsZero() || wire.Created.Location() != time.UTC || wire.Created.Before(after) || wire.Created.After(now) || wire.State != "ENABLED" || !wire.Checksum || len(wire.Etag) < 3 || len(wire.Etag) > 256 || wire.Etag[0] != '"' || wire.Etag[len(wire.Etag)-1] != '"' || strings.ContainsAny(wire.Etag, "\r\n\t") {
		return EscrowVersionWrite{}, errEscrow
	}
	parts := strings.Split(parent, "/")
	if len(parts) != 4 || parts[0] != "projects" || parts[2] != "secrets" || !projectPattern.MatchString(parts[1]) || parts[3] == "" {
		return EscrowVersionWrite{}, errEscrow
	}
	prefix := "projects/" + projectNumber + "/secrets/" + parts[3] + "/versions/"
	if !strings.HasPrefix(wire.Name, prefix) {
		return EscrowVersionWrite{}, errEscrow
	}
	version := strings.TrimPrefix(wire.Name, prefix)
	id, err := strconv.ParseUint(version, 10, 64)
	number, numberErr := strconv.ParseUint(projectNumber, 10, 64)
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != version || numberErr != nil || number == 0 || strconv.FormatUint(number, 10) != projectNumber {
		return EscrowVersionWrite{}, errEscrow
	}
	actual := []string{}
	for _, replica := range wire.Replication.UserManaged.Replicas {
		actual = append(actual, replica.Location)
	}
	expected := append([]string(nil), regions...)
	slices.Sort(actual)
	slices.Sort(expected)
	if len(expected) == 0 || !slices.Equal(actual, expected) {
		return EscrowVersionWrite{}, errEscrow
	}
	return EscrowVersionWrite{Version: wire.Name, AddedAt: wire.Created, Etag: wire.Etag}, nil
}

func escrowDecode(raw []byte, target any, keys string) bool {
	if len(raw) == 0 || len(raw) > 32<<10 || !utf8.Valid(raw) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if !escrowJSONValue(decoder, strings.Fields(keys), 0) {
		return false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return false
	}
	decoder = json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target) == nil
}
func escrowJSONValue(decoder *json.Decoder, allowed []string, depth int) bool {
	if depth > 8 {
		return false
	}
	token, err := decoder.Token()
	if err != nil || token == nil {
		return false
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return true
	}
	switch delimiter {
	case '{':
		seen := map[string]bool{}
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return false
			}
			name, ok := key.(string)
			if !ok || seen[name] || !slices.Contains(allowed, name) {
				return false
			}
			seen[name] = true
			if !escrowJSONValue(decoder, allowed, depth+1) {
				return false
			}
		}
		end, err := decoder.Token()
		return err == nil && end == json.Delim('}')
	case '[':
		for decoder.More() {
			if !escrowJSONValue(decoder, allowed, depth+1) {
				return false
			}
		}
		end, err := decoder.Token()
		return err == nil && end == json.Delim(']')
	default:
		return false
	}
}
