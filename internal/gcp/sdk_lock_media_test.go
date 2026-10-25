// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func lockMediaArgs() []string {
	return []string{"storage", "cat", "gs://example-control/locks/test-environment.json#123", "--account=operator@example.invalid", "--project=example-project", "--quiet", "--verbosity=error"}
}

func TestSDKLockMediaRoutingRequiresExactPinnedTarget(t *testing.T) {
	root, python := fakeWorkerSDK(t, fakeGcloudMain)
	boundary := workerBoundary(t, root, python)
	args := lockMediaArgs()
	pool, request, ok := routeSDKWorker(boundary.resolvedExecutable, boundary.environment, args)
	if !ok || pool == nil || request["program"] != sdkLockMediaProgram {
		t.Fatal("lock SDK route absent")
	}
	argv, ok := request["argv"].([]string)
	if !ok || len(argv) != 2 || argv[0] != root {
		t.Fatal("foreign SDK root")
	}
	var target sdkLockMediaTarget
	if json.Unmarshal([]byte(argv[1]), &target) != nil || target.Generation != "123" || target.Bucket != "example-control" || target.Object != "locks/test-environment.json" || target.Account != "operator@example.invalid" || target.Project != "example-project" {
		t.Fatal("target changed")
	}
	for _, uri := range []string{"gs://example-control/locks/test-environment.json", "gs://example-control/locks/test-environment.json#0", "gs://example-control/locks/test-environment.json#0123", "gs://example-control/locks/test-environment.json#-1", "gs://example-control/locks/test-environment.json#9223372036854775808", "gs://example-control/locks/test-environment.json#123#124", "gs://example-control/policy/test-environment.json#123", "gs://example-control/locks/../test-environment.json#123", "https://example.invalid/locks/test-environment.json#123"} {
		changed := append([]string(nil), args...)
		changed[2] = uri
		if _, ok := parseSDKLockMediaTarget(changed); ok {
			t.Fatal("invalid URI admitted", uri)
		}
		if _, _, ok := routeSDKWorker(boundary.resolvedExecutable, boundary.environment, changed); ok {
			t.Fatal("invalid URI routed", uri)
		}
	}
	for _, changed := range [][]string{args[:6], append(append([]string(nil), args...), "--impersonate-service-account=foreign@example.invalid"), {"storage", "cat", args[2], "--account=", args[4], args[5], args[6]}, {"storage", "cat", args[2], args[3], "--project=", args[5], args[6]}} {
		if _, ok := parseSDKLockMediaTarget(changed); ok {
			t.Fatal("invalid flags admitted")
		}
	}
}

// These stubs execute the production embedded program through the real worker
// protocol, including its binary output, bound, errors, and SDK request shape.
func fakeLockMediaSDK(t *testing.T, root string) {
	t.Helper()
	files := map[string]string{
		"lib/googlecloudsdk/core/properties.py": `class Property:
    def __getattr__(self, name): return self
    def Set(self, value): pass
VALUES = Property()
`,
		"lib/googlecloudsdk/core/credentials/__init__.py": "",
		"lib/googlecloudsdk/core/credentials/creds_context_managers.py": `class CredentialProvidersManager:
    def __enter__(self): return self
    def __exit__(self, *args): pass
`,
		"lib/googlecloudsdk/api_lib/__init__.py":      "",
		"lib/googlecloudsdk/api_lib/util/__init__.py": "",
		"lib/googlecloudsdk/api_lib/util/apis.py": `class Objects:
    def Get(self, request, download):
        assert set(request) == {"bucket", "object", "generation"}
        assert request["bucket"] == "example-control"
        assert request["object"] == "locks/test-environment.json"
        assert request["generation"] > 0
        assert download.options == {"auto_transfer": False, "chunksize": 32768, "num_retries": 0}
        generation = request["generation"]
        if generation == 124: raise ValueError("synthetic-sensitive")
        if generation == 125: download.stream.write(b"x" * 32769)
        elif generation == 126: pass
        elif generation == 127:
            download.stream.write(b"x" * 32000)
            download.stream.write(b"x" * 769)
        elif generation == 128: download.stream.write(b"x" * 32768)
        else: download.stream.write(b"{\"lock\":\"exact\"}\n\x00\xff")
class Client:
    objects = Objects()
def GetClientInstance(api, version, **options):
    assert api == "storage" and version == "v1"
    assert options == {"http_timeout_sec": 30, "skip_activation_prompt": True}
    return Client()
`,
		"lib/googlecloudsdk/generated_clients/__init__.py":                            "",
		"lib/googlecloudsdk/generated_clients/apis/__init__.py":                       "",
		"lib/googlecloudsdk/generated_clients/apis/storage/__init__.py":               "",
		"lib/googlecloudsdk/generated_clients/apis/storage/v1/__init__.py":            "",
		"lib/googlecloudsdk/generated_clients/apis/storage/v1/storage_v1_messages.py": "def StorageObjectsGetRequest(**kwargs): return kwargs\n",
		"lib/third_party/apitools/__init__.py":                                        "",
		"lib/third_party/apitools/base/__init__.py":                                   "",
		"lib/third_party/apitools/base/py/__init__.py":                                "",
		"lib/third_party/apitools/base/py/transfer.py": `class Download:
    def StreamInChunks(self): pass
    @classmethod
    def FromStream(cls, stream, **options):
        value = cls(); value.stream = stream; value.options = options
        return value
`,
	}
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSDKLockMediaWorkerPreservesBytesAndRejectsIncompleteReads(t *testing.T) {
	root, python := fakeWorkerSDK(t, fakeGcloudMain)
	fakeLockMediaSDK(t, root)
	boundary := workerBoundary(t, root, python)
	request := cliRequest(lockMediaArgs()...)
	request.Executable = boundary.configuredExecutable
	request.StdoutLimitBytes = 32768
	for _, generation := range []string{"123", "124", "125", "126", "127", "128", "123"} {
		request.Arguments[2] = "gs://example-control/locks/test-environment.json#" + generation
		result, err := boundary.Run(context.Background(), request)
		switch generation {
		case "123":
			if err != nil || string(result.Stdout) != "{\"lock\":\"exact\"}\n\x00\xff" {
				t.Fatal("bytes changed", err)
			}
		case "128":
			if err != nil || len(result.Stdout) != 32768 {
				t.Fatal("boundary rejected", err)
			}
		default:
			if err == nil || len(result.Stdout) != 0 || strings.Contains(result.Stderr.String(), "synthetic-sensitive") {
				t.Fatal("invalid read admitted or leaked", generation)
			}
		}
	}
}
