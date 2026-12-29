// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
)

func automationReleasedFixture() []byte {
	raw := []byte(`{"schema":"ctrldb.ctrlboard.dev/lock/v2","project":"example-project","environment":"example","state":"released","excludesHostAutomations":false,"readers":[],"cliVersion":"v0.0.0-test","recordSha256":""}`)
	sum := sha256.Sum256(raw)
	return bytes.Replace(raw, []byte(`"recordSha256":""`), []byte(`"recordSha256":"`+hex.EncodeToString(sum[:])+`"`), 1)
}

func automationLockFixture(t *testing.T, fault string, cancel context.CancelFunc) (hostlock.Target, BootResourceIdentity, *http.Client, *http.Client, *int) {
	t.Helper()
	return automationLockContentFixture(t, fault, cancel, automationReleasedFixture())
}

func automationLockContentFixture(t *testing.T, fault string, cancel context.CancelFunc, raw []byte) (hostlock.Target, BootResourceIdentity, *http.Client, *http.Client, *int) {
	t.Helper()
	resources := bootIdentityFixture()
	target := hostlock.Target{Project: resources.Project, ProjectNumber: resources.ProjectNumber, Environment: "example", Bucket: "example-control", BucketGeneration: "123456789", BucketCreatedAt: time.Now().UTC().Add(-time.Hour)}
	return automationLockContentForTargetFixture(t, fault, cancel, raw, target, resources)
}

func automationLockContentForTargetFixture(t *testing.T, fault string, cancel context.CancelFunc, raw []byte, target hostlock.Target, resources BootResourceIdentity) (hostlock.Target, BootResourceIdentity, *http.Client, *http.Client, *int) {
	t.Helper()
	metadata, api, _ := bootClients(t, resources, fault, cancel, true)
	calls := 0
	if fault == "held" {
		raw = bytes.Replace(raw, []byte(`"state":"released"`), []byte(`"state":"held"`), 1)
	}
	if fault == "legacy" {
		raw = bytes.Replace(raw, []byte("lock/v2"), []byte("lock/v1"), 1)
	}
	checksum := make([]byte, 4)
	binary.BigEndian.PutUint32(checksum, crc32.Checksum(raw, crc32.MakeTable(crc32.Castagnoli)))
	created := time.Now().UTC().Add(-time.Minute)
	api.Transport = escrowTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodGet || r.URL.Scheme != "https" || r.URL.Host != "storage.googleapis.com" || r.Body != nil || r.Header.Get("Authorization") != "Bearer synthetic-test-token-not-a-credential" || r.Header.Get("Cache-Control") != "no-cache" {
			t.Fatal("unsafe storage request")
		}
		bucketPath := "/storage/v1/b/" + target.Bucket
		var value map[string]any
		var data []byte
		step := calls
		if fault == "generation changes" {
			// Every snapshot ends at its second metadata read; a maintenance
			// observation may then read again.
			step = (calls-1)%4 + 1
		}
		switch step {
		case 1, 5:
			if r.URL.Path != bucketPath || r.URL.Query().Get("fields") != automationBucketFields || len(r.URL.Query()) != 1 {
				t.Fatal("unbound bucket lookup")
			}
			value = map[string]any{"name": target.Bucket, "projectNumber": target.ProjectNumber, "generation": target.BucketGeneration, "timeCreated": target.BucketCreatedAt}
			if fault == "bucket replacement" || fault == "bucket changes after" && calls == 5 {
				value["generation"] = "999999999"
			}
			if fault == "foreign bucket project" {
				value["projectNumber"] = "999999999999"
			}
			if fault == "bucket creation changes" {
				value["timeCreated"] = target.BucketCreatedAt.Add(time.Second)
			}
			if fault == "unknown field" {
				value["extra"] = true
			}
		case 2, 4:
			if r.URL.Path != bucketPath+"/o/"+target.ObjectName() || !strings.Contains(r.URL.EscapedPath(), url.PathEscape(target.ObjectName())) || r.URL.Query().Get("fields") != automationLockFields || len(r.URL.Query()) != 1 {
				t.Fatal("unbound current lock metadata lookup")
			}
			value = map[string]any{"bucket": target.Bucket, "name": target.ObjectName(), "generation": "999", "metageneration": "1", "size": strconv.Itoa(len(raw)), "crc32c": base64.StdEncoding.EncodeToString(checksum), "timeCreated": created}
			switch fault {
			case "generation changes":
				if step == 4 {
					value["generation"] = "1000"
				}
			case "metadata changes":
				if calls == 4 {
					value["metageneration"] = "2"
				}
			case "leading-zero generation":
				value["generation"] = "0999"
			case "foreign object":
				value["name"] = "locks/foreign.json"
			case "wrong size":
				value["size"] = strconv.Itoa(len(raw) + 1)
			case "future creation":
				value["timeCreated"] = created.Add(time.Hour)
			case "wrong checksum":
				value["crc32c"] = "AAAAAA=="
			}
		case 3:
			q := r.URL.Query()
			if r.URL.Path != bucketPath+"/o/"+target.ObjectName() || q.Get("alt") != "media" || q.Get("generation") != "999" || q.Get("ifGenerationMatch") != "999" || q.Get("ifMetagenerationMatch") != "1" || len(q) != 4 {
				t.Fatal("unpinned lock download")
			}
			data = bytes.Clone(raw)
			if fault == "tampered bytes" {
				data[0] ^= 1
			}
			if fault == "oversize" {
				data = bytes.Repeat([]byte("x"), (64<<10)+1)
			}
			if fault == "canceled during" {
				cancel()
			}
		default:
			t.Fatal("unexpected read or retry")
		}
		if data == nil {
			data, _ = json.Marshal(value)
		}
		if fault == "duplicate field" {
			data = append([]byte(`{"name":"foreign",`), data[1:]...)
		}
		status, header := http.StatusOK, http.Header{}
		switch fault {
		case "denied":
			status = http.StatusForbidden
		case "missing lock":
			if calls == 2 {
				status = http.StatusNotFound
			}
		case "redirect":
			status = http.StatusTemporaryRedirect
			header.Set("Location", "https://foreign.example.invalid")
		case "encoding":
			header.Set("Content-Encoding", "gzip")
		case "transport":
			return nil, errors.New("synthetic private provider diagnostic")
		}
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(bytes.NewReader(data))}, nil
	})
	return target, resources, metadata, api, &calls
}

func TestAutomationLockObservationPinsOriginalBucketAndCurrentGeneration(t *testing.T) {
	target, resources, metadata, api, calls := automationLockFixture(t, "", nil)
	o, err := observeAutomationLock(context.Background(), target, resources, metadata, api)
	if err != nil || *calls != 5 || !o.fresh(target, time.Now().UTC()) || o.generation != "999" {
		t.Fatal("released original lock unavailable", err, *calls)
	}
	if o.fresh(target, o.validUntil) || o.fresh(target, o.observedAt.Add(-time.Nanosecond)) {
		t.Fatal("observation freshness boundary")
	}
	target.BucketGeneration = "999999999"
	if o.fresh(target, time.Now().UTC()) {
		t.Fatal("observation retargeted")
	}
}

func TestAutomationLockObservationRefusesUncertainForeignAndHeldState(t *testing.T) {
	for _, fault := range []string{"held", "legacy", "bucket replacement", "bucket changes after", "foreign bucket project", "bucket creation changes", "unknown field", "duplicate field", "generation changes", "metadata changes", "leading-zero generation", "foreign object", "wrong size", "future creation", "wrong checksum", "tampered bytes", "oversize", "canceled during", "canceled before", "denied", "missing lock", "redirect", "encoding", "transport", "wrong account", "invalid target"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			target, resources, metadata, api, calls := automationLockFixture(t, fault, cancel)
			if fault == "canceled before" {
				cancel()
			}
			if fault == "invalid target" {
				target.BucketGeneration = "0"
			}
			o, err := observeAutomationLock(ctx, target, resources, metadata, api)
			if err != hostlock.ErrUnavailable || o.digest != "" || o.generation != "" {
				t.Fatal("unsafe released evidence", err)
			}
			if (fault == "canceled before" || fault == "invalid target" || fault == "wrong account") && *calls != 0 {
				t.Fatal("provider read after admission refusal")
			}
		})
	}
}
