// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"sync/atomic"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"github.com/googleapis/gax-go/v2"
	cloudresourcemanager "google.golang.org/api/cloudresourcemanager/v1"
	"google.golang.org/api/googleapi"
	iam "google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
	"google.golang.org/protobuf/encoding/protojson"
)

// iamGoogleWrite is the typed form of one IAM client mutation. The render
// functions attach it to the SDK command; with a configured Google identity it
// is dispatched through the official client instead of the command.
type iamGoogleWrite struct {
	kind                                string
	common                              commandContext
	accountID, displayName, description string
	email, uniqueID, roleID, etag       string
	subnet, region                      string
	// document is the exact policy or role JSON the command would read from
	// its file; the caller attaches it after rendering.
	document []byte
}

const (
	iamWriteAccountCreate = "account-create"
	iamWriteAccountDelete = "account-delete"
	iamWriteAccountPolicy = "account-policy"
	iamWriteRoleCreate    = "role-create"
	iamWriteRoleUpdate    = "role-update"
	iamWriteRoleDelete    = "role-delete"
	iamWriteProjectPolicy = "project-policy"
	iamWriteSubnetPolicy  = "subnet-policy"
)

const googleIAMPolicyProjection = "bindings,etag,version"

var errGoogleIAMWrite = errors.New("google IAM mutation refused or uncertain")

// iamServiceAccountIDPattern is the account ID part of a reviewed account email.
var iamServiceAccountIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)

// googleIAMWriteRequest is the one HTTP request the official client must send.
type googleIAMWriteRequest struct {
	host, method, path, query string
	body                      []byte
}

func googleIAMWriteRequestFor(w iamGoogleWrite) (googleIAMWriteRequest, bool) {
	common := w.common
	fail := func() (googleIAMWriteRequest, bool) { return googleIAMWriteRequest{}, false }
	if !accountPattern.MatchString(common.account) || !runProjectPattern.MatchString(common.project) {
		return fail()
	}
	query := func(fields string, extra ...string) string {
		values := url.Values{"alt": {"json"}, "prettyPrint": {"false"}}
		if fields != "" {
			values.Set("fields", fields)
		}
		for i := 0; i+1 < len(extra); i += 2 {
			values.Set(extra[i], extra[i+1])
		}
		return values.Encode()
	}
	project := common.project
	body := func(value any) ([]byte, bool) {
		raw, err := json.Marshal(value)
		return raw, err == nil
	}
	policy := func() (json.RawMessage, bool) {
		parsed, err := iamParsePolicy(w.document)
		if err != nil || parsed.Version != iamPolicyVersion || len(w.document) == 0 || len(w.document) > iamStdoutLimit {
			return nil, false
		}
		return json.RawMessage(w.document), true
	}
	role := func(withEtag bool) (json.RawMessage, bool) {
		var document iamRoleDocument
		if decodeNetworkProviderJSON(w.document, &document) != nil || document.Title == "" || len(document.IncludedPermissions) == 0 || (document.Etag != "") != withEtag || (withEtag && !iamEtagPattern.MatchString(document.Etag)) {
			return nil, false
		}
		return json.RawMessage(w.document), true
	}
	switch w.kind {
	case iamWriteAccountCreate:
		if !iamServiceAccountIDPattern.MatchString(w.accountID) || w.displayName == "" || w.description == "" || len(w.document) != 0 {
			return fail()
		}
		raw, ok := body(map[string]any{"accountId": w.accountID, "serviceAccount": map[string]string{"displayName": w.displayName, "description": w.description}})
		if !ok {
			return fail()
		}
		return googleIAMWriteRequest{"iam.googleapis.com", http.MethodPost, "/v1/projects/" + project + "/serviceAccounts", query(googleIAMAccountProjection), raw}, true
	case iamWriteAccountDelete:
		if !iamUniqueIDPattern.MatchString(w.uniqueID) || len(w.document) != 0 {
			return fail()
		}
		return googleIAMWriteRequest{"iam.googleapis.com", http.MethodDelete, "/v1/projects/-/serviceAccounts/" + w.uniqueID, query(""), nil}, true
	case iamWriteAccountPolicy:
		document, ok := policy()
		if !ok || !iamServiceAccountEmailPattern.MatchString(w.email) || !iamServiceAccountBelongsToProject(w.email, project) {
			return fail()
		}
		raw, ok := body(map[string]any{"policy": document})
		if !ok {
			return fail()
		}
		return googleIAMWriteRequest{"iam.googleapis.com", http.MethodPost, "/v1/projects/" + project + "/serviceAccounts/" + w.email + ":setIamPolicy", query(googleIAMPolicyProjection), raw}, true
	case iamWriteRoleCreate:
		document, ok := role(false)
		if !ok || !iamRoleIDPattern.MatchString(w.roleID) {
			return fail()
		}
		raw, ok := body(map[string]any{"roleId": w.roleID, "role": document})
		if !ok {
			return fail()
		}
		return googleIAMWriteRequest{"iam.googleapis.com", http.MethodPost, "/v1/projects/" + project + "/roles", query(googleIAMRoleProjection), raw}, true
	case iamWriteRoleUpdate:
		document, ok := role(true)
		if !ok || !iamRoleIDPattern.MatchString(w.roleID) {
			return fail()
		}
		return googleIAMWriteRequest{"iam.googleapis.com", http.MethodPatch, "/v1/" + IAMCustomRoleName(project, w.roleID), query(googleIAMRoleProjection), document}, true
	case iamWriteRoleDelete:
		if !iamRoleIDPattern.MatchString(w.roleID) || !iamEtagPattern.MatchString(w.etag) || len(w.document) != 0 {
			return fail()
		}
		return googleIAMWriteRequest{"iam.googleapis.com", http.MethodDelete, "/v1/" + IAMCustomRoleName(project, w.roleID), query(googleIAMRoleProjection, "etag", w.etag), nil}, true
	case iamWriteProjectPolicy:
		document, ok := policy()
		if !ok {
			return fail()
		}
		// The SDK command derives the mask from the file's keys and always
		// includes bindings and etag: the rendered document has exactly these.
		raw, ok := body(map[string]any{"policy": document, "updateMask": "bindings,etag,version"})
		if !ok {
			return fail()
		}
		return googleIAMWriteRequest{"cloudresourcemanager.googleapis.com", http.MethodPost, "/v1/projects/" + project + ":setIamPolicy", query(googleIAMPolicyProjection), raw}, true
	case iamWriteSubnetPolicy:
		document, ok := policy()
		if !ok || !networkNamePattern.MatchString(w.subnet) || !networkRegionPattern.MatchString(w.region) {
			return fail()
		}
		raw, ok := body(map[string]any{"policy": document})
		if !ok {
			return fail()
		}
		return googleIAMWriteRequest{"compute.googleapis.com", http.MethodPost, "/compute/v1/projects/" + project + "/regions/" + w.region + "/subnetworks/" + w.subnet + "/setIamPolicy", url.Values{"fields": {googleIAMPolicyProjection}}.Encode(), raw}, true
	}
	return fail()
}

// runGoogleWrite dispatches one IAM mutation through the official client. It
// never falls back to the SDK command, retries, or reads after an uncertain
// outcome; the callers' existing readback and conflict logic decides.
func (client *IAMClient) runGoogleWrite(ctx context.Context, command iamCommand) ([]byte, error) {
	if command.write == nil || client.googleIdentity == nil || ctx == nil || ctx.Err() != nil || client.commandTimeout <= 0 || client.commandTimeout > iamMaxCommandTimeout {
		return nil, iamError(IAMFailureInvalid, command.schema)
	}
	write := *command.write
	if _, ok := googleIAMWriteRequestFor(write); !ok {
		return nil, iamError(IAMFailureInvalid, command.schema)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	raw, err := client.googleIdentity.iamWrite(bounded, write)
	if err != nil || bounded.Err() != nil {
		return nil, iamError(IAMFailureProcess, command.schema)
	}
	return raw, nil
}

func (r *googleIdentityReader) iamWrite(ctx context.Context, write iamGoogleWrite) ([]byte, error) {
	common := write.common
	expected, ok := googleIAMWriteRequestFor(write)
	if ctx == nil || ctx.Err() != nil || !ok {
		return nil, errGoogleIAMWrite
	}
	identity := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return nil, errGoogleIAMWrite
	}
	defer r.closeIdle()
	if _, err := r.readWithCredentials(ctx, identity, creds); err != nil {
		return nil, errGoogleIAMWrite
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleIAMWriteHTTP{base: r.base, write: write, expected: expected}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{common.project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errGoogleIAMWrite
	}
	hc.Timeout = 30 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	// The transport keeps the authoritative projected response; typed
	// decoding is advisory.
	_ = googleIAMWriteDispatch(ctx, hc, logger, common.project, write)
	if ctx.Err() != nil || !transport.observed {
		return nil, errGoogleIAMWrite
	}
	return bytes.Clone(transport.raw), nil
}

func googleIAMWriteDispatch(ctx context.Context, hc *http.Client, logger *slog.Logger, project string, w iamGoogleWrite) error {
	switch w.kind {
	case iamWriteSubnetPolicy:
		var policy computepb.Policy
		if (protojson.UnmarshalOptions{}).Unmarshal(w.document, &policy) != nil {
			return errGoogleIAMWrite
		}
		api, err := compute.NewSubnetworksRESTClient(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
		if err != nil {
			return err
		}
		defer func() { _ = api.Close() }()
		_, err = api.SetIamPolicy(ctx, &computepb.SetIamPolicySubnetworkRequest{Project: project, Region: w.region, Resource: w.subnet, RegionSetPolicyRequestResource: &computepb.RegionSetPolicyRequest{Policy: &policy}}, gax.WithRetry(func() gax.Retryer { return nil }))
		return err
	case iamWriteProjectPolicy:
		var policy cloudresourcemanager.Policy
		if json.Unmarshal(w.document, &policy) != nil {
			return errGoogleIAMWrite
		}
		api, err := cloudresourcemanager.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://cloudresourcemanager.googleapis.com/"), option.WithLogger(logger))
		if err != nil {
			return err
		}
		_, err = api.Projects.SetIamPolicy(project, &cloudresourcemanager.SetIamPolicyRequest{Policy: &policy, UpdateMask: "bindings,etag,version"}).Fields(googleapi.Field(googleIAMPolicyProjection)).Context(ctx).Do()
		return err
	}
	api, err := iam.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return err
	}
	switch w.kind {
	case iamWriteAccountCreate:
		_, err = api.Projects.ServiceAccounts.Create("projects/"+project, &iam.CreateServiceAccountRequest{AccountId: w.accountID, ServiceAccount: &iam.ServiceAccount{DisplayName: w.displayName, Description: w.description}}).Fields(googleapi.Field(googleIAMAccountProjection)).Context(ctx).Do()
	case iamWriteAccountDelete:
		_, err = api.Projects.ServiceAccounts.Delete("projects/-/serviceAccounts/" + w.uniqueID).Context(ctx).Do()
	case iamWriteAccountPolicy:
		var policy iam.Policy
		if json.Unmarshal(w.document, &policy) != nil {
			return errGoogleIAMWrite
		}
		_, err = api.Projects.ServiceAccounts.SetIamPolicy("projects/"+project+"/serviceAccounts/"+w.email, &iam.SetIamPolicyRequest{Policy: &policy}).Fields(googleapi.Field(googleIAMPolicyProjection)).Context(ctx).Do()
	case iamWriteRoleCreate, iamWriteRoleUpdate:
		var role iam.Role
		if json.Unmarshal(w.document, &role) != nil {
			return errGoogleIAMWrite
		}
		if w.kind == iamWriteRoleCreate {
			_, err = api.Projects.Roles.Create("projects/"+project, &iam.CreateRoleRequest{RoleId: w.roleID, Role: &role}).Fields(googleapi.Field(googleIAMRoleProjection)).Context(ctx).Do()
		} else {
			_, err = api.Projects.Roles.Patch(IAMCustomRoleName(project, w.roleID), &role).Fields(googleapi.Field(googleIAMRoleProjection)).Context(ctx).Do()
		}
	case iamWriteRoleDelete:
		_, err = api.Projects.Roles.Delete(IAMCustomRoleName(project, w.roleID)).Etag(w.etag).Fields(googleapi.Field(googleIAMRoleProjection)).Context(ctx).Do()
	default:
		return errGoogleIAMWrite
	}
	return err
}

// googleIAMWriteHTTP admits exactly the reviewed request once and keeps the
// complete successful response for the caller's existing parser.
type googleIAMWriteHTTP struct {
	base     http.RoundTripper
	write    iamGoogleWrite
	expected googleIAMWriteRequest
	used     atomic.Bool
	observed bool
	raw      []byte
}

func (t *googleIAMWriteHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	expected, ok := googleIAMWriteRequestFor(t.write)
	if !ok || expected.host != t.expected.host || expected.method != t.expected.method || expected.path != t.expected.path || expected.query != t.expected.query || !bytes.Equal(expected.body, t.expected.body) || req == nil || req.URL == nil || req.Method != expected.method || req.URL.Scheme != "https" || req.URL.Host != expected.host || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != expected.path || req.URL.Path != expected.path || (req.Host != "" && req.Host != req.URL.Host) || req.Header.Get("If-Match") != "" || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Context().Err() != nil || t.used.Swap(true) {
		return nil, errGoogleIAMWrite
	}
	// The generated Compute client sends no query; the projection is added
	// here as the reader does. Discovery clients must send it themselves.
	sentQuery := req.URL.RawQuery
	if expected.host == "compute.googleapis.com" {
		if sentQuery != "" {
			return nil, errGoogleIAMWrite
		}
		sentQuery = expected.query
	}
	if q, err := url.ParseQuery(sentQuery); err != nil || q.Encode() != expected.query {
		return nil, errGoogleIAMWrite
	}
	var sent []byte
	if expected.body == nil {
		if req.Body != nil && req.Body != http.NoBody {
			return nil, errGoogleIAMWrite
		}
	} else {
		if req.Body == nil || req.Body == http.NoBody {
			return nil, errGoogleIAMWrite
		}
		var err error
		sent, err = io.ReadAll(io.LimitReader(req.Body, iamStdoutLimit+1))
		_ = req.Body.Close()
		// The typed request must carry exactly the reviewed policy, role or
		// account fields; an empty string and an omitted field are equivalent.
		if err != nil || len(sent) > iamStdoutLimit || !sameIAMWriteJSON(sent, expected.body) {
			return nil, errGoogleIAMWrite
		}
	}
	projected := req.Clone(req.Context())
	projected.URL.RawQuery = expected.query
	if sent != nil {
		projected.Body = io.NopCloser(bytes.NewReader(sent))
		projected.ContentLength = int64(len(sent))
		projected.GetBody = nil
	}
	res, err := t.base.RoundTrip(projected)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, errGoogleIAMWrite
	}
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, iamStdoutLimit+1))
	closeErr := res.Body.Close()
	// A complete 200 is a dispatched mutation even when its body is malformed:
	// the callers parse it and, on a parse failure, confirm by fresh readback,
	// exactly as for a successful command with unparseable output.
	if readErr != nil || closeErr != nil || len(raw) > iamStdoutLimit || req.Context().Err() != nil || res.StatusCode != http.StatusOK {
		return nil, errGoogleIAMWrite
	}
	t.raw, t.observed = raw, true
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return res, nil
}

// sameIAMWriteJSON compares two request bodies by value with exact numbers.
// Empty strings, empty arrays and objects, and nulls are treated as absent,
// matching the generated clients' omission of empty fields.
func sameIAMWriteJSON(a, b []byte) bool {
	decode := func(raw []byte) (any, bool) {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		var value any
		if decoder.Decode(&value) != nil || decoder.More() {
			return nil, false
		}
		return pruneEmptyJSON(value), true
	}
	left, ok := decode(a)
	if !ok {
		return false
	}
	right, ok := decode(b)
	return ok && reflect.DeepEqual(left, right)
}

func pruneEmptyJSON(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, item := range v {
			if pruned := pruneEmptyJSON(item); pruned != nil {
				out[key] = pruned
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case []any:
		out := make([]any, 0, len(v))
		for _, item := range v {
			out = append(out, pruneEmptyJSON(item))
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case string:
		if v == "" {
			return nil
		}
	}
	return value
}
