// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostcatalog"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostsession"
)

// JobRequest contains only non-secret approved identities. Paths are derived
// from the supported host layout, never supplied as arbitrary bind mounts.
// Rendering is not approval, file-ownership proof, or authority to execute.
type JobRequest struct {
	Layout                                           hostlayout.Layout
	ScriptID, BundleSHA256, ClaimSHA256, OperationID string
	ReplicaSet, MemberDNS                            string
	ExpiresAt                                        time.Time
}

type Job struct {
	body         []byte
	name, digest string
	request      JobRequest
}

func (j Job) JSON() []byte        { return append([]byte(nil), j.body...) }
func (j Job) Name() string        { return j.name }
func (j Job) SHA256() string      { return j.digest }
func (j Job) Request() JobRequest { return j.request }

var operationName = regexp.MustCompile(`^op-[0-9a-f]{16}$`)
var replicaSetName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// RenderJob fixes the command, image, privilege boundary, temporary mounts, and
// secret file locations for one initialization script. Credentials never enter
// the request or serialized container configuration. The enclosing runtime must
// stage a verified copy of the signed script and CA in the operation input
// directory, readable by UID 10001, then revalidate all source-file identities/modes
// immediately before creation, journal the returned full ID before starting,
// and prove termination and cleanup before advancing the durable host claim.
func RenderJob(r JobRequest, now time.Time) (Job, error) {
	script, err := hostcatalog.Lookup(r.ScriptID)
	if err != nil || !r.Layout.Valid() || !fullID.MatchString(r.BundleSHA256) || !fullID.MatchString(r.ClaimSHA256) || !operationName.MatchString(r.OperationID) || !replicaSetName.MatchString(r.ReplicaSet) || !validDNS(r.MemberDNS) || now.IsZero() || r.ExpiresAt.Nanosecond() != 0 || !r.ExpiresAt.After(now) || r.ExpiresAt.Sub(now) > hostsession.MaxDuration {
		return Job{}, errors.New("invalid initialization job identity or approval window")
	}
	root := r.Layout.StackDirectory()
	input := path.Join(root, "operations", r.OperationID, "input")
	mounts := []jobMount{
		{"bind", path.Join(input, r.ScriptID+".js"), "/script.js", true},
		{"bind", path.Join(input, "ca.pem"), "/ca.pem", true},
	}
	for _, name := range script.SecretNames() {
		file := "root-password"
		if name == "MDB_PBM_PASSWORD" {
			file = "pbm-password"
		}
		mounts = append(mounts, jobMount{"bind", path.Join(root, "operations", r.OperationID, "secrets", file), "/run/secrets/" + file, true})
	}
	body := map[string]any{
		"Image":      host.MongoImage,
		"Entrypoint": []string{"/usr/bin/mongosh"},
		"Cmd":        []string{"--nodb", "--norc", "--quiet", "--file", "/script.js"},
		"User":       "10001:10001", "WorkingDir": "/tmp",
		"AttachStdout": true, "AttachStderr": true,
		"OpenStdin": false, "StdinOnce": false, "Tty": false,
		"Env": []string{
			"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"GOSU_VERSION=1.19", "JSYAML_VERSION=3.13.1",
			"JSYAML_CHECKSUM=662e32319bdd378e91f67578e56a34954b0a2e33aca11d70ab9f4826af24b941",
			"MONGO_PACKAGE=mongodb-org", "MONGO_REPO=repo.mongodb.org", "MONGO_MAJOR=8.0", "MONGO_VERSION=8.0.32",
			"GLIBC_TUNABLES=glibc.pthread.rseq=0", "HOME=/tmp", "NO_COLOR=1", "MDB_REPLICA_SET=" + r.ReplicaSet,
			"MDB_MEMBER_DNS=" + r.MemberDNS, "MDB_OPERATION_ID=" + r.OperationID,
			"MDB_OPERATION_EXPIRES_AT=" + r.ExpiresAt.UTC().Format(time.RFC3339)},
		"ExposedPorts": map[string]any{"27017/tcp": map[string]any{}},
		"Volumes":      map[string]any{"/data/db": map[string]any{}, "/data/configdb": map[string]any{}},
		"Labels": map[string]string{"org.opencontainers.image.version": "24.04", "dev.ctrldb.operation": r.OperationID,
			"dev.ctrldb.claim-sha256": r.ClaimSHA256, "dev.ctrldb.bundle-sha256": r.BundleSHA256,
			"dev.ctrldb.script": r.ScriptID, "dev.ctrldb.script-sha256": script.SHA256()},
		"Healthcheck": map[string]any{"Test": []string{"NONE"}},
		"HostConfig": map[string]any{
			"NetworkMode": "host", "ReadonlyRootfs": true, "Privileged": false,
			"CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges:true"},
			"RestartPolicy": map[string]any{"Name": "no", "MaximumRetryCount": 0},
			"AutoRemove":    false, "Init": true,
			"PidMode": "", "IpcMode": "private", "CgroupnsMode": "private", "UTSMode": "", "UsernsMode": "",
			"PublishAllPorts": false, "Runtime": "runc",
			"Mounts": mounts,
			// Override both VOLUME destinations inherited from the Mongo image:
			// job creation must not implicitly allocate anonymous data volumes.
			"Tmpfs": map[string]string{
				"/run/secrets":   host.BindParentTmpfsOptions,
				"/tmp":           "rw,noexec,nosuid,nodev,size=64m,mode=1777",
				"/data/db":       "rw,noexec,nosuid,nodev,size=1m,mode=0700,uid=10001,gid=10001",
				"/data/configdb": "rw,noexec,nosuid,nodev,size=1m,mode=0700,uid=10001,gid=10001",
			},
			"Memory": int64(512 << 20), "MemorySwap": int64(512 << 20), "NanoCpus": int64(500000000), "PidsLimit": 64,
			"Ulimits":   []map[string]any{{"Name": "core", "Soft": 0, "Hard": 0}, {"Name": "nofile", "Soft": 1024, "Hard": 1024}},
			"LogConfig": map[string]any{"Type": "json-file", "Config": map[string]string{"max-size": "1m", "max-file": "1"}},
		},
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return Job{}, errors.New("initialization job encoding failed")
	}
	sum := sha256.Sum256(encoded)
	return Job{body: encoded, name: r.Layout.StackName() + "-" + r.OperationID + "-" + r.ScriptID, digest: hex.EncodeToString(sum[:]), request: r}, nil
}

type jobMount struct {
	Type     string `json:"Type"`
	Source   string `json:"Source"`
	Target   string `json:"Target"`
	ReadOnly bool   `json:"ReadOnly,omitempty"`
}

func validDNS(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") || !strings.ContainsAny(name, "abcdefghijklmnopqrstuvwxyz") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}
