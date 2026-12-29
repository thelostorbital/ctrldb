// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"golang.org/x/crypto/ssh"
)

type bootstrapJournal struct {
	before, results    int
	refuse, loseResult bool
	intent             BootstrapReview
}

func (j *bootstrapJournal) BeforeBootstrap(_ context.Context, r BootstrapReview) error {
	j.before++
	j.intent = r
	if j.refuse {
		return errors.New("intent unavailable")
	}
	return nil
}
func (j *bootstrapJournal) RecordBootstrapResult(_ context.Context, r BootstrapReview, _ BootstrapReceipt) error {
	j.results++
	if r != j.intent || j.loseResult {
		return errors.New("result unavailable")
	}
	return nil
}
func bootstrapPayload(t *testing.T) (program, archive, key []byte, digest string) {
	t.Helper()
	program = append([]byte{0x7f, 'E', 'L', 'F', 2, 1}, bytes.Repeat([]byte{1}, 100)...)
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	key = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	files := map[string][]byte{"ctrldb-agent": []byte("synthetic agent"), "ctrldb-run": []byte("synthetic runner")}
	checksums := fmt.Sprintf("%s  ctrldb-agent\n%s  ctrldb-run\n", bootstrapDigest(files["ctrldb-agent"]), bootstrapDigest(files["ctrldb-run"]))
	files["AGENT-CHECKSUMS.txt"] = []byte(checksums)
	manifest := hostinstall.Manifest{Schema: "HostReleaseV1", Version: "0.1.1-dev", Platform: "linux/amd64"}
	for _, name := range []string{"AGENT-CHECKSUMS.txt", "ctrldb-agent", "ctrldb-run"} {
		mode := uint32(0750)
		if name == "AGENT-CHECKSUMS.txt" {
			mode = 0640
		}
		manifest.Files = append(manifest.Files, hostinstall.File{Name: name, SHA256: bootstrapDigest(files[name]), Mode: mode})
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	signature, err := ecdsa.SignASN1(rand.Reader, private, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	files["release-manifest.json"], files["release-manifest.sig"] = raw, signature
	names := []string{}
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var output bytes.Buffer
	writer := tar.NewWriter(&output)
	for _, name := range names {
		mode := int64(0640)
		if name == "ctrldb-agent" || name == "ctrldb-run" {
			mode = 0750
		}
		if err := writer.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(files[name])), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(files[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return program, output.Bytes(), key, bootstrapDigest(raw)
}

func bootstrapSSH(t *testing.T, digest string, mode string, reply ...func(string) ([]byte, uint32)) (net.Conn, BootstrapRequest, <-chan []byte, <-chan string) {
	t.Helper()
	host, user := signer(t), signer(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := BootstrapRequest{SSH: Request{User: "operator", Stack: "/opt/ctrldb-test", ReleaseSHA256: digest, HostKey: host.PublicKey(), Signer: user, ExpiresAt: time.Now().UTC().Add(time.Minute).Truncate(time.Second)}, OperationID: "op-0123456789abcdef", Project: "example-project", Zone: "us-central1-a", InstanceID: "12345"}
	payload := make(chan []byte, 1)
	commands := make(chan string, 1)
	done := make(chan struct{})
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if !bytes.Equal(k.Marshal(), user.PublicKey().Marshal()) {
			return nil, errSession
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	go func() {
		defer close(done)
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = raw.Close() }()
		conn, channels, requests, err := ssh.NewServerConn(raw, cfg)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		go ssh.DiscardRequests(requests)
		incoming, ok := <-channels
		if !ok {
			return
		}
		ch, reqs, err := incoming.Accept()
		if err != nil {
			return
		}
		defer func() { _ = ch.Close() }()
		req, ok := <-reqs
		if !ok || req.Type != "exec" {
			return
		}
		var command struct{ Command string }
		if ssh.Unmarshal(req.Payload, &command) != nil {
			return
		}
		commands <- command.Command
		_ = req.Reply(true, nil)
		if strings.HasPrefix(mode, "growth-") {
			payload <- volumeGrowthSSHReply(ch, conn, mode)
			return
		}
		if strings.HasPrefix(mode, "volume-") {
			payload <- volumeSSHReply(ch, conn, mode)
			return
		}
		data, err := io.ReadAll(io.LimitReader(ch, 1<<20))
		if err != nil {
			return
		}
		payload <- data
		if len(reply) != 0 {
			response, code := reply[0](command.Command)
			_, _ = ch.Write(response)
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
			return
		}
		if strings.HasPrefix(mode, "enroll-") {
			enrollmentSSHReply(ch, conn, data, mode)
			return
		}
		if strings.HasPrefix(mode, "verify-") {
			args := strings.Fields(command.Command)
			result := BootstrapVerification{Schema: "HostInstallationVerificationV1", ManifestSHA256: commandFlag(args, "--bundle-sha256"), PublicKeySHA256: commandFlag(args, "--key-sha256"), SignatureSHA256: commandFlag(args, "--signature-sha256"), ResultSHA256: commandFlag(args, "--result-sha256"), Files: 3, SnapshotSHA256: strings.Repeat("e", 64)}
			if mode == "verify-wrong-hash" {
				result.ResultSHA256 = strings.Repeat("f", 64)
			}
			if mode == "verify-wrong-count" {
				result.Files = 4
			}
			raw, _ := json.Marshal(result)
			raw = append(raw, '\n')
			if mode == "verify-duplicate" {
				raw = append([]byte(`{"Files":3,`), raw[1:]...)
			}
			if mode == "verify-overflow" {
				raw = bytes.Repeat([]byte("x"), 9000)
			}
			if mode == "verify-stall" {
				_ = conn.Wait()
				return
			}
			_, _ = ch.Write(raw)
			code := uint32(0)
			if mode == "verify-failed-exit" {
				code = 1
			}
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
			return
		}
		receipt := BootstrapReceipt{"BootstrapResultV1", "installed", r.OperationID, "ctrldb-test", digest, true, true, true, time.Now().UTC(), r.SSH.ExpiresAt}
		switch mode {
		case "wrong-target":
			receipt.Operation = "op-ffffffffffffffff"
		case "incomplete":
			receipt.Activated = false
		case "blocked":
			receipt.State = "blocked"
			receipt.ActivationPossible, receipt.Activated = false, false
		case "future":
			receipt.RecordedAt = time.Now().UTC().Add(time.Hour)
		}
		if mode == "stall" {
			_, _ = io.Copy(io.Discard, ch)
			_ = conn.Wait()
			return
		}
		encoded, _ := json.Marshal(receipt)
		if mode == "refused" {
			encoded, _ = json.Marshal(BootstrapRefusal{"BootstrapRefusalV1", "existing-stack", r.OperationID, "ctrldb-test", digest, time.Now().UTC(), r.SSH.ExpiresAt})
		}
		encoded = append(encoded, '\n')
		if mode == "duplicate" {
			encoded = append([]byte(`{"state":"installed",`), encoded[1:]...)
		}
		if mode == "overflow" {
			encoded = bytes.Repeat([]byte("x"), 9000)
		}
		_, _ = ch.Write(encoded)
		code := uint32(0)
		if mode == "failed-exit" || mode == "refused" {
			code = 1
		}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
	}()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		_ = listener.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("bootstrap SSH fixture leaked")
		}
	})
	return conn, r, payload, commands
}

func TestBootstrapTransfersVerifiedBytesAndRecordsExactOutcome(t *testing.T) {
	program, archive, key, digest := bootstrapPayload(t)
	conn, r, payload, commands := bootstrapSSH(t, digest, "ok")
	r.BootstrapSHA256 = bootstrapDigest(program)
	journal := &bootstrapJournal{}
	outcome, err := InstallBootstrap(context.Background(), dialed(t, conn), r, program, archive, key, journal)
	if err != nil || !outcome.DispatchAttempted || outcome.Receipt == nil || journal.before != 1 || journal.results != 1 {
		t.Fatal("bootstrap failed", err, outcome, journal)
	}
	got := <-payload
	if !bytes.Equal(got, append(bytes.Clone(program), archive...)) {
		t.Fatal("upload framing differs")
	}
	command := <-commands
	want := "/usr/bin/sudo -n -- /bin/sh -c '" + bootstrapLoader + "' ctrldb-bootstrap-loader " + strconv.Itoa(len(program)) + " " + r.BootstrapSHA256 + " install --approved-digest " + digest + " --stack-name ctrldb-test --operation-id " + r.OperationID + " --expires-at " + r.SSH.ExpiresAt.Format(time.RFC3339) + " --project example-project --zone us-central1-a --instance-id 12345"
	if command != want || journal.intent.ReceiverSHA256 != bootstrapDigest([]byte(bootstrapLoader)) || journal.intent.ArchiveSHA256 != bootstrapDigest(archive) {
		t.Fatal("unbound dispatch")
	}
}

func TestBootstrapFailureNeverClaimsCompletionOrRetries(t *testing.T) {
	for _, mode := range []string{"wrong-target", "incomplete", "blocked", "future", "duplicate", "overflow", "failed-exit", "lost-result", "intent-failure", "wrong-host"} {
		t.Run(mode, func(t *testing.T) {
			program, archive, key, digest := bootstrapPayload(t)
			conn, r, _, commands := bootstrapSSH(t, digest, mode)
			r.BootstrapSHA256 = bootstrapDigest(program)
			journal := &bootstrapJournal{refuse: mode == "intent-failure", loseResult: mode == "lost-result"}
			if mode == "wrong-host" {
				r.SSH.HostKey = signer(t).PublicKey()
			}
			result, err := InstallBootstrap(context.Background(), dialed(t, conn), r, program, archive, key, journal)
			if err == nil {
				t.Fatal("failed bootstrap succeeded")
			}
			if result.DispatchAttempted != (mode != "intent-failure") {
				t.Fatal("dispatch ambiguity lost")
			}
			if mode == "lost-result" || mode == "failed-exit" || mode == "blocked" {
				if result.Receipt == nil || journal.results != 1 {
					t.Fatal("known remote result lost")
				}
			} else if result.Receipt != nil || journal.results != 0 {
				t.Fatal("invalid completion recorded")
			}
			if mode == "intent-failure" || mode == "wrong-host" {
				select {
				case <-commands:
					t.Fatal("refused request dispatched")
				default:
				}
			}
		})
	}
}

func TestBootstrapRejectsUntrustedInputsBeforeIntentOrSSH(t *testing.T) {
	for _, fault := range []string{"program", "archive", "key", "operation", "project", "zone", "instance", "stack", "expired", "user"} {
		t.Run(fault, func(t *testing.T) {
			program, archive, key, digest := bootstrapPayload(t)
			r := BootstrapRequest{SSH: Request{User: "operator", Stack: "/opt/ctrldb-test", ReleaseSHA256: digest, HostKey: signer(t).PublicKey(), Signer: signer(t), ExpiresAt: time.Now().UTC().Add(time.Minute).Truncate(time.Second)}, BootstrapSHA256: bootstrapDigest(program), OperationID: "op-0123456789abcdef", Project: "example-project", Zone: "us-central1-a", InstanceID: "12345"}
			switch fault {
			case "program":
				program[8] ^= 1
			case "archive":
				archive[len(archive)/2] ^= 1
			case "key":
				key = []byte("untrusted")
			case "operation":
				r.OperationID = "op;id"
			case "project":
				r.Project = "project;id"
			case "zone":
				r.Zone = "zone;id"
			case "instance":
				r.InstanceID = "012345"
			case "stack":
				r.SSH.Stack = "/opt/ctrldb;id"
			case "expired":
				r.SSH.ExpiresAt = time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
			case "user":
				r.SSH.User = "operator;id"
			}
			journal := &bootstrapJournal{}
			dials := 0
			dial := func(context.Context) (net.Conn, error) { dials++; return nil, errSession }
			result, err := InstallBootstrap(context.Background(), dial, r, program, archive, key, journal)
			if err == nil || result.DispatchAttempted || journal.before != 0 {
				t.Fatal("untrusted upload admitted")
			}
			if dials != 0 {
				t.Fatal("invalid input reached SSH")
			}
		})
	}
}

func TestBootstrapCancellationLeavesDispatchAmbiguous(t *testing.T) {
	program, archive, key, digest := bootstrapPayload(t)
	conn, r, payload, _ := bootstrapSSH(t, digest, "stall")
	r.BootstrapSHA256 = bootstrapDigest(program)
	journal := &bootstrapJournal{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		outcome BootstrapOutcome
		err     error
	}
	done := make(chan result, 1)
	dial := dialed(t, conn)
	go func() { o, e := InstallBootstrap(ctx, dial, r, program, archive, key, journal); done <- result{o, e} }()
	select {
	case <-payload:
	case <-time.After(5 * time.Second):
		t.Fatal("upload did not reach server")
	}
	cancel()
	select {
	case got := <-done:
		if got.err == nil || !got.outcome.DispatchAttempted || got.outcome.Receipt != nil || journal.results != 0 {
			t.Fatal("canceled upload reported completion")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("canceled upload remained blocked")
	}
}

func TestVerifyBootstrapPayloadBeforeProviderAccess(t *testing.T) {
	for _, fault := range []string{"valid", "nil context", "canceled", "program drift", "wrong ELF", "archive drift", "wrong key", "wrong bundle", "invalid pin"} {
		t.Run(fault, func(t *testing.T) {
			program, archive, key, digest := bootstrapPayload(t)
			pin := bootstrapDigest(program)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "nil context":
				ctx = nil
			case "canceled":
				cancel()
			case "program drift":
				program[len(program)-1] ^= 1
			case "wrong ELF":
				program[0] = 0
				pin = bootstrapDigest(program)
			case "archive drift":
				archive[512] ^= 1
			case "wrong key":
				_, _, key, _ = bootstrapPayload(t)
			case "wrong bundle":
				digest = strings.Repeat("0", 64)
			case "invalid pin":
				pin = "not-a-pin"
			}
			err := VerifyBootstrapPayload(ctx, program, archive, key, pin, digest)
			if (err == nil) != (fault == "valid") {
				t.Fatalf("payload preflight result: %v", err)
			}
		})
	}
}

func TestBootstrapRevalidatesBytesAfterSuccessfulPreflight(t *testing.T) {
	program, archive, key, digest := bootstrapPayload(t)
	pin := bootstrapDigest(program)
	if err := VerifyBootstrapPayload(context.Background(), program, archive, key, pin, digest); err != nil {
		t.Fatal(err)
	}
	program[len(program)-1] ^= 1
	conn, request, _, commands := bootstrapSSH(t, digest, "ok")
	request.BootstrapSHA256 = pin
	journal := &bootstrapJournal{}
	outcome, err := InstallBootstrap(context.Background(), dialed(t, conn), request, program, archive, key, journal)
	if err == nil || outcome.DispatchAttempted || journal.before != 0 {
		t.Fatal("changed payload reached intent or dispatch")
	}
	select {
	case <-commands:
		t.Fatal("changed payload reached SSH command")
	default:
	}

}

func TestBootstrapPreservesVerifiedRefusalWithoutReportingInstallation(t *testing.T) {
	program, archive, key, digest := bootstrapPayload(t)
	conn, r, _, commands := bootstrapSSH(t, digest, "refused")
	r.BootstrapSHA256 = bootstrapDigest(program)
	journal := &bootstrapJournal{}
	outcome, err := InstallBootstrap(context.Background(), dialed(t, conn), r, program, archive, key, journal)
	if err == nil || !outcome.DispatchAttempted || outcome.Receipt != nil || outcome.Refusal == nil || outcome.Refusal.Reason != "existing-stack" || journal.before != 1 || journal.results != 0 {
		t.Fatal("refusal conflated with completion or ambiguity", outcome, err)
	}
	<-commands
}

func TestBootstrapRefusalRequiresCanonicalExactScope(t *testing.T) {
	now := time.Now().UTC()
	r := BootstrapRequest{OperationID: "op-1111111111111111", SSH: Request{Stack: "/opt/ctrldb-test", ReleaseSHA256: strings.Repeat("a", 64), ExpiresAt: now.Add(time.Minute)}}
	for _, fault := range []string{"valid", "schema", "reason", "operation", "stack", "digest", "expiry", "future", "stale", "duplicate", "unknown", "trailing", "empty"} {
		t.Run(fault, func(t *testing.T) {
			v := BootstrapRefusal{"BootstrapRefusalV1", "existing-stack", r.OperationID, "ctrldb-test", r.SSH.ReleaseSHA256, now, r.SSH.ExpiresAt}
			switch fault {
			case "schema":
				v.Schema = "BootstrapResultV1"
			case "reason":
				v.Reason = "unknown"
			case "operation":
				v.Operation = "op-2222222222222222"
			case "stack":
				v.Stack = "ctrldb-other"
			case "digest":
				v.Digest = strings.Repeat("b", 64)
			case "expiry":
				v.ExpiresAt = v.ExpiresAt.Add(time.Second)
			case "future":
				v.RecordedAt = now.Add(time.Minute)
			case "stale":
				v.RecordedAt = now.Add(-time.Minute)
			}
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			raw = append(raw, '\n')
			switch fault {
			case "duplicate":
				raw = append([]byte(`{"schema":"BootstrapRefusalV1",`), raw[1:]...)
			case "unknown":
				raw = append([]byte(`{"unknown":true,`), raw[1:]...)
			case "trailing":
				raw = append(raw, []byte("{}")...)
			case "empty":
				raw = nil
			}
			if (parseBootstrapRefusal(raw, r, now, now) != nil) != (fault == "valid") {
				t.Fatal("unproven refusal admitted")
			}
		})
	}
}

// commandFlag returns the value after the only occurrence of name.
func commandFlag(fields []string, name string) string {
	value := ""
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == name {
			if value != "" {
				return ""
			}
			value = fields[i+1]
		}
	}
	return value
}

// Before installation no agent exists: the reviewed control-object read is
// carried to the pinned ctrldb-bootstrap, never as an installed-agent prefix.
func TestBootstrapCarriesControlReadToPinnedInstaller(t *testing.T) {
	for _, mode := range []string{"ok", "foreign-project", "foreign-zone", "foreign-instance"} {
		t.Run(mode, func(t *testing.T) {
			program, archive, key, digest := bootstrapPayload(t)
			conn, r, _, commands := bootstrapSSH(t, digest, "ok")
			r.BootstrapSHA256 = bootstrapDigest(program)
			target := controlTarget()
			target.Control.Project, target.InstanceID, target.Zone = r.Project, r.InstanceID, r.Zone
			target.ServiceAccount = "example-host@" + r.Project + ".iam.gserviceaccount.com"
			switch mode {
			case "foreign-project":
				target.Control.Project = "other-project"
				target.ServiceAccount = "example-host@other-project.iam.gserviceaccount.com"
			case "foreign-zone":
				target.Zone = "us-central1-b"
			case "foreign-instance":
				target.InstanceID = "54321"
			}
			r.SSH.ControlRead = &target
			journal := &bootstrapJournal{}
			_, err := InstallBootstrap(context.Background(), dialed(t, conn), r, program, archive, key, journal)
			if mode != "ok" {
				if err == nil || journal.before != 0 {
					t.Fatal("foreign control target admitted")
				}
				select {
				case <-commands:
					t.Fatal("foreign control target dispatched")
				default:
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			command := <-commands
			encoded, _ := json.Marshal(target)
			if !strings.HasPrefix(command, "/usr/bin/sudo -n -- /bin/sh -c '") || strings.Contains(command, "ctrldb-agent") || !strings.HasSuffix(command, " --instance-id 12345 --control-read "+base64.StdEncoding.EncodeToString(encoded)) {
				t.Fatal("control-object read not bound to the pinned installer")
			}
		})
	}
}

// The loader is a fixed, reviewable program: quoted verbatim, absolute tool
// paths, the upload unlinked before the digest check, and execution only of
// the checked descriptor after the check.
func TestBootstrapLoaderIsFixedAndChecksBeforeExecution(t *testing.T) {
	if strings.Contains(bootstrapLoader, "'") || strings.Contains(bootstrapLoader, "python") {
		t.Fatal("loader cannot be quoted verbatim or names an interpreter")
	}
	for _, line := range strings.Split(strings.TrimSuffix(bootstrapLoader, "\n"), "\n") {
		for _, word := range strings.Fields(line) {
			if strings.HasPrefix(word, "/") && !strings.HasPrefix(word, "/usr/bin/") && !strings.HasPrefix(word, "/tmp/ctrldb-bootstrap.") && word != "/proc/self/fd/3" {
				t.Fatal("loader uses an unexpected absolute path", word)
			}
		}
	}
	order := []string{"set -eu\n", "umask 077\n", "/usr/bin/head -c \"$1\"", "exec 3<\"$d/x\"", "/usr/bin/rm -rf -- \"$d\"\n", "/usr/bin/sha256sum <&3)\" = \"$2  -\" ]", "shift 2\n", "exec /proc/self/fd/3 \"$@\"\n"}
	at := 0
	for _, step := range order {
		next := strings.Index(bootstrapLoader[at:], step)
		if next < 0 {
			t.Fatal("loader step missing or out of order", step)
		}
		at += next + len(step)
	}
	if bootstrapLoader[at:] != "" || strings.Count(bootstrapLoader, "exec ") != 2 {
		t.Fatal("loader executes anything else")
	}
}
