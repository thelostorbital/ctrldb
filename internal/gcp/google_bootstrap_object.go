// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"sync/atomic"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"
)

var errBootstrapObject = errors.New("bootstrap executable upload refused or unverified; preserve records and investigate; do not retry")

const (
	bootstrapObjectFields      = "bucket,name,generation,size,crc32c,md5Hash,contentType"
	bootstrapObjectLimit       = 128 << 20
	bootstrapObjectResponseMax = 16 << 10
)

// bootstrapObjectTarget is the closed upload of the reviewed ctrldb-bootstrap
// executable: exact bucket, object, content hashes and size.
type bootstrapObjectTarget struct {
	Account       string `json:"account"`
	Project       string `json:"project"`
	ProjectNumber string `json:"projectNumber"`
	RequestID     string `json:"requestId"`
	Bucket        string `json:"bucket"`
	Object        string `json:"object"`
	SHA256        string `json:"sha256"`
	Size          int64  `json:"size"`
	CRC32C        string `json:"crc32c"`
	MD5           string `json:"md5"`
}

func newBootstrapObjectTarget(account, project, projectNumber, requestID string, body provision.BootstrapObjectBody, executable []byte) (bootstrapObjectTarget, error) {
	sum := sha256.Sum256(executable)
	if len(executable) == 0 || len(executable) > bootstrapObjectLimit || hex.EncodeToString(sum[:]) != body.SHA256 || body.Object != provision.BootstrapObjectName(body.SHA256) ||
		body.ContentType != "application/octet-stream" || !storageBucketNamePattern.MatchString(body.Bucket) || !accountPattern.MatchString(account) ||
		!runProjectPattern.MatchString(project) || !iamUniqueIDPattern.MatchString(projectNumber) || requestID == "" {
		return bootstrapObjectTarget{}, errBootstrapObject
	}
	var crc [4]byte
	binary.BigEndian.PutUint32(crc[:], crc32.Checksum(executable, crc32.MakeTable(crc32.Castagnoli)))
	digest := md5.Sum(executable)
	return bootstrapObjectTarget{account, project, projectNumber, requestID, body.Bucket, body.Object, body.SHA256, int64(len(executable)),
		base64.StdEncoding.EncodeToString(crc[:]), base64.StdEncoding.EncodeToString(digest[:])}, nil
}

func (t bootstrapObjectTarget) valid() bool {
	return accountPattern.MatchString(t.Account) && runProjectPattern.MatchString(t.Project) && iamUniqueIDPattern.MatchString(t.ProjectNumber) && t.RequestID != "" &&
		storageBucketNamePattern.MatchString(t.Bucket) && iamSHA256Pattern.MatchString(t.SHA256) && t.Object == provision.BootstrapObjectName(t.SHA256) &&
		t.Size > 0 && t.Size <= bootstrapObjectLimit && t.CRC32C != "" && t.MD5 != ""
}

// bootstrapObjectObservation is the fixed field projection of the stored object.
type bootstrapObjectObservation struct {
	Bucket      string `json:"bucket"`
	Name        string `json:"name"`
	Generation  string `json:"generation"`
	Size        string `json:"size"`
	CRC32C      string `json:"crc32c"`
	MD5Hash     string `json:"md5Hash"`
	ContentType string `json:"contentType"`
}

// matches requires the exact reviewed object, a positive generation, and the
// uploaded bytes' size and both checksums.
func (o bootstrapObjectObservation) matches(t bootstrapObjectTarget) bool {
	generation, err := strconv.ParseUint(o.Generation, 10, 63)
	return err == nil && generation > 0 && strconv.FormatUint(generation, 10) == o.Generation && o.Bucket == t.Bucket && o.Name == t.Object &&
		o.Size == strconv.FormatInt(t.Size, 10) && o.CRC32C == t.CRC32C && o.MD5Hash == t.MD5 && o.ContentType == "application/octet-stream"
}

func parseBootstrapObjectObservation(raw []byte) (bootstrapObjectObservation, error) {
	var o bootstrapObjectObservation
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if len(raw) == 0 || len(raw) > bootstrapObjectResponseMax || decoder.Decode(&o) != nil || decoder.More() {
		return bootstrapObjectObservation{}, errBootstrapObject
	}
	return o, nil
}

func (r *googleIdentityReader) bootstrapObjectService(ctx context.Context, t bootstrapObjectTarget, transport http.RoundTripper, timeout time.Duration) (*storage.Service, error) {
	identity := googleIdentityTarget{Account: t.Account, Project: t.Project, ProjectNumber: t.ProjectNumber}
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return nil, errGoogleDeploymentObjectCredentials
	}
	if _, err := r.readWithCredentials(ctx, identity, creds); err != nil {
		return nil, errGoogleDeploymentObjectCredentials
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	client, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{t.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errBootstrapObject
	}
	client.Timeout = timeout
	client.CheckRedirect = noGoogleIdentityRedirect
	return storage.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
}

// Upload attempt limits. Live uploads of the 44.7 MB executable took 1.8 to 18
// seconds in attempts 118 to 126 (11 Dec 2026). In attempts 127 and 128 the
// uploads stalled (271 s, then three 90 s attempts) while every other
// provider call kept working. A probe from the same workstation then showed
// each new connection to storage.googleapis.com, over IPv4 or IPv6, either
// sending at 3.4 to 5 MB/s or crawling at 120 to 140 KB/s. An attempt that
// has sent less than bootstrapObjectMinimumProgress after
// bootstrapObjectProgressCheck is therefore abandoned for a fresh connection
// (a crawling connection has sent about 3 MB by then, a working one has
// finished), and no attempt may run past bootstrapObjectAttemptTimeout.
var (
	bootstrapObjectAttemptTimeout  = 90 * time.Second
	bootstrapObjectProgressCheck   = 20 * time.Second
	bootstrapObjectMinimumProgress = int64(10 << 20)
)

// bootstrapObjectAttempts is how many uploads one insert may send; the
// caller's stage deadline normally ends the sequence first.
const bootstrapObjectAttempts = 10

// insertBootstrapObject uploads the exact executable create-only and returns
// the stored object's field projection. An attempt ended by its own time
// limit or by too little progress is sent again on a new connection, at most
// bootstrapObjectAttempts times in all, while the caller's context lasts.
// Resending cannot create a second or different object: the name is the
// executable's SHA-256, every upload requires that no object exists
// (ifGenerationMatch=0), and an existing object is adopted only when its size
// and both checksums equal the reviewed executable's. Any other failure
// stops; an unknown outcome is investigated from the journal.
func (r *googleIdentityReader) insertBootstrapObject(ctx context.Context, t bootstrapObjectTarget, executable []byte) ([]byte, error) {
	sum := sha256.Sum256(executable)
	if int64(len(executable)) != t.Size || hex.EncodeToString(sum[:]) != t.SHA256 {
		return nil, errBootstrapObject
	}
	for attempt := 1; ; attempt++ {
		bounded, cancel := context.WithTimeout(ctx, bootstrapObjectAttemptTimeout)
		transport := &googleBootstrapObjectUploadHTTP{base: r.base, target: t}
		var slow atomic.Bool
		watch := time.AfterFunc(bootstrapObjectProgressCheck, func() {
			if transport.sent.Load() < min(bootstrapObjectMinimumProgress, t.Size) {
				slow.Store(true)
				cancel()
			}
		})
		raw, err := r.insertBootstrapObjectOnce(bounded, t, executable, transport)
		watch.Stop()
		stalled := slow.Load() || errors.Is(bounded.Err(), context.DeadlineExceeded)
		cancel()
		if err == nil || !stalled || ctx.Err() != nil || attempt == bootstrapObjectAttempts {
			return raw, err
		}
	}
}

// insertBootstrapObjectOnce sends one create-only multipart upload.
func (r *googleIdentityReader) insertBootstrapObjectOnce(ctx context.Context, t bootstrapObjectTarget, executable []byte, transport *googleBootstrapObjectUploadHTTP) ([]byte, error) {
	defer r.closeIdle()
	api, err := r.bootstrapObjectService(ctx, t, transport, 15*time.Minute)
	if err != nil {
		return nil, err
	}
	// ChunkSize(0) selects one multipart request; without WithRetry the
	// generated client sends it once, and the transport refuses a redispatch.
	call := api.Objects.Insert(t.Bucket, &storage.Object{Name: t.Object, ContentType: "application/octet-stream", Crc32c: t.CRC32C, Md5Hash: t.MD5}).
		IfGenerationMatch(0).
		Media(bytes.NewReader(executable), googleapi.ContentType("application/octet-stream"), googleapi.ChunkSize(0)).
		Fields(googleapi.Field(bootstrapObjectFields)).Context(ctx)
	noteProviderMutation("control")
	_, err = call.Do()
	if raw := transport.response(); err == nil && len(raw) > 0 {
		return raw, nil
	}
	// The name is content-addressed: an object already present (a re-apply or a
	// restore into the retained control bucket) is adopted only when its size
	// and both checksums equal the reviewed executable's; anything else refuses.
	var apiError *googleapi.Error
	if errors.As(err, &apiError) && apiError.Code == http.StatusPreconditionFailed && ctx.Err() == nil {
		raw, readErr := r.readBootstrapObject(ctx, t)
		if readErr != nil {
			return nil, errBootstrapObject
		}
		if observed, parseErr := parseBootstrapObjectObservation(raw); parseErr == nil && observed.matches(t) {
			return raw, nil
		}
		return nil, errBootstrapObject
	}
	if err == nil {
		err = errBootstrapObject
	}
	return nil, err
}

// readBootstrapObject reads the current object's field projection.
func (r *googleIdentityReader) readBootstrapObject(ctx context.Context, t bootstrapObjectTarget) ([]byte, error) {
	defer r.closeIdle()
	transport := &googleBootstrapObjectReadHTTP{base: r.base, target: t}
	api, err := r.bootstrapObjectService(ctx, t, transport, 30*time.Second)
	if err != nil {
		return nil, err
	}
	if _, err := api.Objects.Get(t.Bucket, t.Object).Fields(googleapi.Field(bootstrapObjectFields)).Context(ctx).Do(); err != nil || ctx.Err() != nil {
		return nil, errBootstrapObject
	}
	if raw := transport.response(); len(raw) > 0 {
		return raw, nil
	}
	return nil, errBootstrapObject
}

func bootstrapObjectQuery(req *http.Request, want map[string]string) bool {
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != len(want) {
		return false
	}
	for key, value := range want {
		if len(q[key]) != 1 || q.Get(key) != value {
			return false
		}
	}
	return true
}

func readBootstrapObjectResponse(req *http.Request, res *http.Response, err error) ([]byte, *http.Response, error) {
	invalid := errors.New("bootstrap object transport rejected")
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, nil, invalid
	}
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, bootstrapObjectResponseMax+1))
	_ = res.Body.Close()
	if readErr != nil || len(raw) > bootstrapObjectResponseMax || req.Context().Err() != nil {
		return nil, nil, invalid
	}
	res.Body = io.NopCloser(bytes.NewReader(raw))
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, res, nil
	}
	return raw, res, nil
}

type googleBootstrapObjectUploadHTTP struct {
	base   http.RoundTripper
	target bootstrapObjectTarget
	used   atomic.Bool
	raw    atomic.Pointer[[]byte]
	sent   atomic.Int64 // request body bytes the network transport has read
}

// countedBody counts the bytes read from an upload body.
type countedBody struct {
	io.ReadCloser
	n *atomic.Int64
}

func (b countedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n.Add(int64(n))
	return n, err
}

func (t *googleBootstrapObjectUploadHTTP) response() []byte {
	if raw := t.raw.Load(); raw != nil {
		return bytes.Clone(*raw)
	}
	return nil
}

func (t *googleBootstrapObjectUploadHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("bootstrap object upload transport rejected")
	if req == nil || req.URL == nil || req.Method != http.MethodPost || req.URL.Scheme != "https" || req.URL.Host != "storage.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" ||
		req.URL.EscapedPath() != "/upload/storage/v1/b/"+url.PathEscape(t.target.Bucket)+"/o" || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil ||
		!bootstrapObjectQuery(req, map[string]string{"uploadType": "multipart", "ifGenerationMatch": "0", "fields": bootstrapObjectFields, "alt": "json", "prettyPrint": "false"}) || t.used.Swap(true) || req.Body == nil {
		return nil, invalid
	}
	forwarded := req.Clone(req.Context())
	forwarded.Body = countedBody{req.Body, &t.sent}
	sent, sendErr := t.base.RoundTrip(forwarded)
	raw, res, err := readBootstrapObjectResponse(req, sent, sendErr)
	if err != nil {
		return nil, err
	}
	if raw != nil {
		if o, parseErr := parseBootstrapObjectObservation(raw); parseErr == nil && o.matches(t.target) {
			t.raw.Store(&raw)
		}
	}
	return res, nil
}

type googleBootstrapObjectReadHTTP struct {
	base   http.RoundTripper
	target bootstrapObjectTarget
	used   atomic.Bool
	raw    atomic.Pointer[[]byte]
}

func (t *googleBootstrapObjectReadHTTP) response() []byte {
	if raw := t.raw.Load(); raw != nil {
		return bytes.Clone(*raw)
	}
	return nil
}

func (t *googleBootstrapObjectReadHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("bootstrap object read transport rejected")
	if req == nil || req.URL == nil || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "storage.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" ||
		req.URL.EscapedPath() != "/storage/v1/b/"+url.PathEscape(t.target.Bucket)+"/o/"+url.PathEscape(t.target.Object) || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil ||
		(req.Body != nil && req.Body != http.NoBody) || !bootstrapObjectQuery(req, map[string]string{"fields": bootstrapObjectFields, "alt": "json", "prettyPrint": "false"}) || t.used.Swap(true) {
		return nil, invalid
	}
	sent, sendErr := t.base.RoundTrip(req)
	raw, res, err := readBootstrapObjectResponse(req, sent, sendErr)
	if err != nil {
		return nil, err
	}
	if raw != nil {
		t.raw.Store(&raw)
	}
	return res, nil
}
