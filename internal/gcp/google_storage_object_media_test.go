// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const objectMediaFixture = `{"schema":"fixture","state":"held"}`

func objectMediaReader(t *testing.T, mode string, body string) (*ReadClient, *int, func() int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, calls := r.base, new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "storage.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		if req.Method != http.MethodGet || req.URL.EscapedPath() != "/storage/v1/b/ctrldb-fixture-control/o/locks%2Fenv.json" || req.URL.RawQuery != "alt=media&generation=1700000000000001&prettyPrint=false" || req.Header.Get("Accept-Encoding") != "identity" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("object read request changed", req.URL.String(), req.Header)
		}
		status, header := 200, http.Header{}
		switch mode {
		case "absent":
			status = 404
		case "encoded":
			header.Set("Content-Encoding", "gzip")
		case "quota":
			status = 429
		}
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})
	c, sdk := googleSnapshotClientFixture(t, r)
	before := len(commandLog(t, sdk))
	return c, calls, func() int { return len(commandLog(t, sdk)) - before }
}

func TestGoogleObjectGenerationRead(t *testing.T) {
	common := commandContext{account: "operator@example.com", project: "example-project"}
	for _, mode := range []string{"ok", "limit", "oversize", "absent", "encoded", "quota", "canceled", "zero generation", "foreign bucket"} {
		t.Run(mode, func(t *testing.T) {
			body := objectMediaFixture
			if mode == "oversize" {
				body += "x"
			}
			c, calls, commands := objectMediaReader(t, mode, body)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			bucket, generation := "ctrldb-fixture-control", int64(1700000000000001)
			switch mode {
			case "zero generation":
				generation = 0
			case "foreign bucket":
				bucket = "Invalid_Bucket"
			}
			got, err := c.readObjectGeneration(ctx, "fixture", common, bucket, "locks/env.json", generation, int64(len(objectMediaFixture)))
			switch mode {
			case "ok", "limit":
				if err != nil || string(got) != objectMediaFixture || *calls != 1 || commands() != 0 {
					t.Fatal("exact generation not returned once", err, *calls)
				}
			case "canceled", "zero generation", "foreign bucket":
				if err == nil || got != nil || *calls != 0 || commands() != 0 {
					t.Fatal("unsafe read dispatched or fell back", *calls)
				}
			default:
				if err == nil || got != nil || *calls != 1 || commands() != 0 {
					t.Fatal("failed read accepted, retried or fell back", err, *calls)
				}
			}
		})
	}
}

func TestGoogleBackupObjectHash(t *testing.T) {
	decoded := strings.Repeat("backup-bytes-", 4096)
	for _, mode := range []string{"ok", "short", "long", "crc", "absent", "pbm chunk", "pbm chunk length", "pbm chunk raw"} {
		t.Run(mode, func(t *testing.T) {
			content := decoded
			if mode == "pbm chunk" || mode == "pbm chunk length" {
				content = string(pbmTestChunk([]byte(decoded)))
			}
			sum := make([]byte, 4)
			binary.BigEndian.PutUint32(sum, crc32.Checksum([]byte(content), crc32.MakeTable(crc32.Castagnoli)))
			crc := base64.StdEncoding.EncodeToString(sum)
			sha := sha256.Sum256([]byte(content))
			body := content
			switch mode {
			case "short":
				body = content[1:]
			case "long":
				body = content + "x"
			}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "storage.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.URL.EscapedPath() != "/storage/v1/b/ctrldb-fixture-backup/o/pitr%2F2026%2Fchunk-0001" || req.URL.RawQuery != "alt=media&generation=1700000000000002&prettyPrint=false" {
					t.Fatal("hash read request changed", req.URL.String())
				}
				status := 200
				if mode == "absent" {
					status = 404
				}
				return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
			})
			c, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			target := backupObjectReadTarget{"operator@example.com", "example-project", "ctrldb-fixture-backup", "pitr/2026/chunk-0001", "1700000000000002", int64(len(content)), crc, 0}
			switch mode {
			case "crc":
				target.crc32c = base64.StdEncoding.EncodeToString([]byte{0, 0, 0, 1})
			case "pbm chunk", "pbm chunk raw":
				target.decoded = int64(len(decoded))
			case "pbm chunk length":
				target.decoded = int64(len(decoded)) - 1
			}
			digest, err := c.hashBackupObject(context.Background(), target, 10*time.Second)
			if mode == "ok" || mode == "pbm chunk" {
				if err != nil || digest.Bytes != int64(len(content)) || digest.Decoded != target.decoded || digest.CRC32C != crc || digest.SHA256 != hex.EncodeToString(sha[:]) || calls != 1 {
					t.Fatal("digest changed", err, digest, calls)
				}
			} else if err == nil || digest != (backupObjectDigest{}) || calls != 1 {
				t.Fatal("mismatched object accepted or retried", mode, calls)
			}
			if len(commandLog(t, sdk)) != before {
				t.Fatal("fell back to the SDK")
			}
		})
	}
}

func TestGoogleObjectMediaTransportBoundary(t *testing.T) {
	target := googleObjectMediaTarget{googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}, "ctrldb-fixture-control", "locks/env.json", 1700000000000001}
	good := "https://storage.googleapis.com/storage/v1/b/ctrldb-fixture-control/o/locks%2Fenv.json?alt=media&generation=1700000000000001&prettyPrint=false"
	for _, mode := range []string{"method", "host", "unescaped", "generation", "extra query", "range", "body", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			tr := &googleObjectMediaHTTP{target: target, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("x")), Request: req}, nil
			})}
			raw := good
			switch mode {
			case "host":
				raw = strings.Replace(raw, "storage.googleapis.com", "foreign.example", 1)
			case "unescaped":
				raw = strings.Replace(raw, "locks%2Fenv.json", "locks/env.json", 1)
			case "generation":
				raw = strings.Replace(raw, "generation=1700000000000001", "generation=1700000000000002", 1)
			case "extra query":
				raw += "&userProject=other"
			}
			req, err := http.NewRequest(http.MethodGet, raw, nil)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "method":
				req.Method = http.MethodPost
			case "range":
				req.Header.Set("Range", "bytes=0-1")
			case "body":
				req.Body = io.NopCloser(strings.NewReader("x"))
			case "repeat":
				res, e := tr.RoundTrip(req)
				if e != nil {
					t.Fatal(e)
				}
				_ = res.Body.Close()
			}
			res, err := tr.RoundTrip(req)
			want := 0
			if mode == "repeat" {
				want = 1
			}
			if err == nil || res != nil || calls != want {
				t.Fatal("unbound or repeated object read", calls)
			}
		})
	}
}
