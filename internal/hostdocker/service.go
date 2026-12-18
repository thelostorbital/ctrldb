// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostsession"
)

// MongoServiceRequest contains only claim bindings. Secrets remain in verified
// host files. This recipe cannot be changed into an arbitrary container.
type MongoServiceRequest struct {
	Layout                                 hostlayout.Layout
	ClaimSHA256, BundleSHA256, OperationID string
	ExpiresAt                              time.Time
}
type MongoService struct {
	request      MongoServiceRequest
	body         []byte
	name, digest string
}

func (s MongoService) JSON() []byte                 { return append([]byte(nil), s.body...) }
func (s MongoService) Name() string                 { return s.name }
func (s MongoService) SHA256() string               { return s.digest }
func (s MongoService) Request() MongoServiceRequest { return s.request }

// RenderMongoService authorizes no provider action. The host owner must prove
// staged config/TLS and empty owned data before creation, then inspect the
// returned full container ID before start. Both image VOLUME destinations are
// covered explicitly to avoid implicit persistent-volume allocation.
func RenderMongoService(r MongoServiceRequest, now time.Time) (MongoService, error) {
	if !r.Layout.Valid() || !fullID.MatchString(r.ClaimSHA256) || !fullID.MatchString(r.BundleSHA256) || !operationName.MatchString(r.OperationID) || now.IsZero() || r.ExpiresAt.Nanosecond() != 0 || !r.ExpiresAt.After(now) || r.ExpiresAt.Sub(now) > hostsession.MaxDuration {
		return MongoService{}, errEngine
	}
	root := r.Layout.StackDirectory()
	body := map[string]any{
		"Image":      host.MongoImage,
		"Entrypoint": []string{"/usr/bin/mongod"}, "Cmd": []string{"--config", "/etc/mongodb/mongod.json"},
		"User": "10001:10001", "WorkingDir": "/tmp",
		"AttachStdout": false, "AttachStderr": false, "OpenStdin": false, "StdinOnce": false, "Tty": false,
		"Env":          []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "GOSU_VERSION=1.19", "JSYAML_VERSION=3.13.1", "JSYAML_CHECKSUM=662e32319bdd378e91f67578e56a34954b0a2e33aca11d70ab9f4826af24b941", "MONGO_PACKAGE=mongodb-org", "MONGO_REPO=repo.mongodb.org", "MONGO_MAJOR=8.0", "MONGO_VERSION=8.0.32", "GLIBC_TUNABLES=glibc.pthread.rseq=0", "HOME=/tmp"},
		"ExposedPorts": map[string]any{"27017/tcp": map[string]any{}},
		"Volumes":      map[string]any{"/data/db": map[string]any{}, "/data/configdb": map[string]any{}},
		"Labels":       map[string]string{"org.opencontainers.image.version": "24.04", "dev.ctrldb.operation": r.OperationID, "dev.ctrldb.claim-sha256": r.ClaimSHA256, "dev.ctrldb.bundle-sha256": r.BundleSHA256, "dev.ctrldb.service": "mongod"},
		"Healthcheck":  map[string]any{"Test": []string{"NONE"}},
		"HostConfig": map[string]any{
			"NetworkMode": "host", "ReadonlyRootfs": true, "Privileged": false,
			"CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges:true"},
			"RestartPolicy": map[string]any{"Name": "unless-stopped", "MaximumRetryCount": 0},
			"AutoRemove":    false, "Init": true,
			"PidMode": "", "IpcMode": "private", "CgroupnsMode": "private", "UTSMode": "", "UsernsMode": "",
			"PublishAllPorts": false, "Runtime": "runc",
			"Mounts": []jobMount{
				{"bind", r.Layout.MongoDataDirectory(), "/data/db", false},
				{"bind", path.Join(root, "config/mongod.json"), "/etc/mongodb/mongod.json", true},
				{"bind", path.Join(root, "tls/mongod"), "/etc/mongodb/tls", true},
				{"bind", path.Join(root, "secrets/mongod-keyfile"), "/run/secrets/mongod-keyfile", true},
			},
			"Tmpfs": map[string]string{
				"/tmp":           "rw,noexec,nosuid,nodev,size=64m,mode=1777",
				"/data/configdb": "rw,noexec,nosuid,nodev,size=1m,mode=0700,uid=10001,gid=10001",
				"/etc/mongodb":   host.BindParentTmpfsOptions,
				"/run/secrets":   host.BindParentTmpfsOptions,
			},
			"Memory": int64(1536 << 20), "MemorySwap": int64(1536 << 20), "NanoCpus": int64(1000000000), "PidsLimit": 512,
			"Ulimits":   []map[string]any{{"Name": "core", "Soft": 0, "Hard": 0}, {"Name": "nofile", "Soft": 64000, "Hard": 64000}},
			"LogConfig": map[string]any{"Type": "local", "Config": map[string]string{"max-size": "10m", "max-file": "3"}},
		},
	}
	data, err := json.Marshal(body)
	if err != nil {
		return MongoService{}, errEngine
	}
	digest := sha256.Sum256(data)
	return MongoService{request: r, body: data, name: r.Layout.StackName() + "-mongod", digest: hex.EncodeToString(digest[:])}, nil
}
