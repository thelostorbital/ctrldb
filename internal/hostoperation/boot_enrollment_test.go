// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

func enrolledBootFixture(t *testing.T, configure ...func(*RunnerInput)) (*os.Root, string, time.Time, ed25519.PrivateKey) {
	t.Helper()
	f := enrolledClaimFixture(t, strings.Repeat("c", 64), configure...)
	grant := f.grant(t)
	raw, sig := signBootFixture(t, grant, f.key)
	if err := writeEnrollmentFile(f.root, "host.boot.authorization.json", raw); err != nil {
		t.Fatal(err)
	}
	if err := writeEnrollmentFile(f.root, "host.boot.authorization.sig", sig); err != nil {
		t.Fatal(err)
	}
	return f.root, f.pin, grant.IssuedAt, f.key
}

type enrolledClaim struct {
	root      *os.Root
	pin       string
	public    ed25519.PublicKey
	key       ed25519.PrivateKey
	claim     *Claim
	request   Request
	validated ValidatedRunnerInput
}

// enrolledClaimFixture enrolls a controller key and acquires the original
// admitted claim; ca binds the request's CA digest.
func enrolledClaimFixture(t *testing.T, ca string, configure ...func(*RunnerInput)) enrolledClaim {
	t.Helper()
	root, data, release, _, client := enrollmentFixture(t)
	var enrollment SessionEnrollmentInput
	if json.Unmarshal(data, &enrollment) != nil {
		t.Fatal("enrollment fixture")
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(public)
	pin := hex.EncodeToString(sum[:])
	enrollment.PublicKey = public
	var input RunnerInput
	if json.Unmarshal(enrollment.RunnerInput, &input) != nil {
		t.Fatal("input fixture")
	}
	for _, apply := range configure {
		apply(&input)
	}
	input.Request.EscrowControllerKeySHA256 = pin
	input.Request.PBMControllerKeySHA256 = pin
	enrollment.RunnerInput, err = json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	data, err = json.Marshal(enrollment)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enrollSession(context.Background(), root, data, release, "0.1.1-dev", pin, client); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	request := input.Request
	request.CASHA256 = ca
	a := InitializationAdmission{"HostInitializationAdmissionV1", request, strings.Repeat("a", 64), now, now.Add(30 * time.Second)}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := VerifyAdmission(public, raw, ed25519.Sign(key, raw), now)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := acquireOnHostAdmitted(context.Background(), root, request, release, now, client, admitted)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = claim.Close() })
	validated, err := ParseRunnerInput(enrollment.RunnerInput, now)
	if err != nil {
		t.Fatal(err)
	}
	return enrolledClaim{root, pin, public, key, claim, request, validated}
}

// grant renders a boot grant for the original claim from its request.
func (f enrolledClaim) grant(t *testing.T) BootAuthorization {
	t.Helper()
	grant, _, _, _ := bootAuthorizationFixture(t)
	request, validated := f.request, f.validated
	grant.ClaimSHA256 = f.claim.Digest()
	grant.OperationID = request.OperationID
	grant.IssuedAt = time.Now().UTC()
	grant.InstallBefore = grant.IssuedAt.Add(30 * time.Second)
	c := &grant.Configuration
	c.PrivateAddress, c.ReplicaSet, c.MemberDNS = validated.address.String(), request.ReplicaSet, request.MemberDNS
	c.ManifestSHA256, c.BundleSHA256, c.EngineSHA256 = request.ManifestSHA256, request.BundleSHA256, request.EngineSHA256
	c.StackDirectory, c.DataMount, c.FilesystemUUID = validated.engine.StackDirectory(), validated.engine.DataMount(), request.FilesystemUUID
	c.Resources.Project, c.Resources.Zone, c.Resources.InstanceID = request.Project, request.Zone, request.InstanceID
	c.Control.Project, c.Control.ProjectNumber, c.Control.Environment = request.Project, c.Resources.ProjectNumber, validated.configuration.Environment()
	c.Resources.InstanceName = validated.configuration.Instance()
	c.Resources.BootDisk.Name = validated.configuration.Instance() + "-boot"
	c.Resources.DataDisk.Name = validated.configuration.DataDisk()
	c.Resources.ServiceAccount = validated.configuration.HostServiceAccount()
	c.BackupSchedule.Time, c.BackupSchedule.JitterMinutes = validated.configuration.BackupSchedule()
	c.Resources.BootDisk.DeviceName, c.Resources.DataDisk.DeviceName = request.BootDevice, request.DataDevice
	layout, err := hostlayout.New(c.StackDirectory, c.DataMount)
	if err != nil {
		t.Fatal(err)
	}
	stack, err := host.RenderStack(validated.address, request.ReplicaSet, layout)
	if err != nil {
		t.Fatal(err)
	}
	for index, content := range map[int][]byte{0: stack.MongodJSON(), 1: validated.engine.ContainerdTOML(), 2: validated.engine.DaemonJSON()} {
		sum := sha256.Sum256(content)
		c.Files[index].SHA256 = hex.EncodeToString(sum[:])
	}
	return grant
}
func TestEnrolledBootReadsProvenanceAfterInstallationExpiry(t *testing.T) {
	root, pin, at, _ := enrolledBootFixture(t)
	later := at.Add(time.Hour)
	proof, records, err := loadEnrolledBoot(root, pin, later)
	if err != nil || proof == nil || len(records) != 7 || proof.InstallableAt(later) {
		t.Fatal("historical provenance rejected or expired activation admitted", err)
	}
	// The original claim is preserved: no startup, closure or replay is implied.
	if _, err := root.Lstat(claimName); err != nil {
		t.Fatal("claim removed")
	}
	if _, err := root.Lstat("host.boot.result.json"); !os.IsNotExist(err) {
		t.Fatal("reader wrote activation result")
	}
	saved := records["controller-session.pub"]
	if err := root.Rename("controller-session.pub", "original-key"); err != nil {
		t.Fatal(err)
	}
	if err := writeEnrollmentFile(root, "controller-session.pub", saved.data); err != nil {
		t.Fatal(err)
	}
	if revalidateBootEnrollment(root, records) == nil {
		t.Fatal("same-byte inode replacement accepted")
	}
}

func TestEnrolledBootRejectsBrokenProvenance(t *testing.T) {
	for _, fault := range []string{"wrong pin", "missing result", "writable key", "symlink key", "changed claim", "wrong signature", "wrong operation", "wrong instance", "wrong CA", "future enrollment", "different input", "unknown claim field", "invalid admission signature", "mismatched admission key", "future claim", "wrong service account", "wrong data disk", "wrong backup schedule"} {
		t.Run(fault, func(t *testing.T) {
			root, pin, at, key := enrolledBootFixture(t)
			switch fault {
			case "wrong pin":
				pin = strings.Repeat("0", 64)
			case "missing result":
				if err := root.Remove("controller-enrollment.result.json"); err != nil {
					t.Fatal(err)
				}
			case "writable key":
				if err := root.Chmod("controller-session.pub", 0666); err != nil {
					t.Fatal(err)
				}
			case "symlink key":
				if err := root.Rename("controller-session.pub", "original-key"); err != nil {
					t.Fatal(err)
				}
				if err := root.Symlink("original-key", "controller-session.pub"); err != nil {
					t.Fatal(err)
				}
			case "changed claim":
				if err := root.WriteFile(claimName, []byte("changed"), 0600); err != nil {
					t.Fatal(err)
				}
			case "wrong signature":
				if err := root.WriteFile("host.boot.authorization.sig", make([]byte, 64), 0600); err != nil {
					t.Fatal(err)
				}
			case "future enrollment":
				raw, err := root.ReadFile("controller-enrollment.result.json")
				if err != nil {
					t.Fatal(err)
				}
				var r SessionEnrollmentReceipt
				if json.Unmarshal(raw, &r) != nil {
					t.Fatal("fixture")
				}
				r.RecordedAt = at.Add(time.Second)
				raw, err = json.Marshal(r)
				if err != nil {
					t.Fatal(err)
				}
				if err := root.WriteFile("controller-enrollment.result.json", raw, 0600); err != nil {
					t.Fatal(err)
				}
			case "different input":
				if err := root.WriteFile("operation-input.json", []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			default:
				raw, err := root.ReadFile("host.boot.authorization.json")
				if err != nil {
					t.Fatal(err)
				}
				var g BootAuthorization
				if json.Unmarshal(raw, &g) != nil {
					t.Fatal("fixture")
				}
				switch fault {
				case "wrong operation":
					g.OperationID = "op-ffffffffffffffff"
				case "wrong service account":
					g.Configuration.Resources.ServiceAccount = "foreign-host@example-project.iam.gserviceaccount.com"
				case "wrong data disk":
					g.Configuration.Resources.DataDisk.Name = "foreign-disk"
				case "wrong backup schedule":
					g.Configuration.BackupSchedule.Time = "13:13"
				case "wrong instance":
					g.Configuration.Resources.InstanceID = "99999"
				case "wrong CA":
					g.Configuration.Files[5].SHA256 = strings.Repeat("d", 64)
					g.Configuration.Files[7].SHA256 = strings.Repeat("d", 64)
				case "invalid admission signature", "mismatched admission key", "future claim":
					claimBytes, err := root.ReadFile(claimName)
					if err != nil {
						t.Fatal(err)
					}
					var claim record
					if json.Unmarshal(claimBytes, &claim) != nil {
						t.Fatal("fixture")
					}
					if fault == "future claim" {
						claim.CreatedAt = g.IssuedAt.Add(time.Second)
					} else {
						var admission map[string]json.RawMessage
						if json.Unmarshal(claim.Admission, &admission) != nil {
							t.Fatal("fixture")
						}
						field, count := "signature", 64
						if fault == "mismatched admission key" {
							field, count = "publicKey", 32
						}
						admission[field], err = json.Marshal(make([]byte, count))
						if err != nil {
							t.Fatal(err)
						}
						// Preserve the production field order so rejection exercises provenance.
						claim.Admission = []byte(`{"schema":` + string(admission["schema"]) + `,"publicKey":` + string(admission["publicKey"]) + `,"document":` + string(admission["document"]) + `,"signature":` + string(admission["signature"]) + `}`)
					}
					claimBytes, err = json.Marshal(claim)
					if err != nil {
						t.Fatal(err)
					}
					sum := sha256.Sum256(claimBytes)
					g.ClaimSHA256 = hex.EncodeToString(sum[:])
					if err := root.WriteFile(claimName, claimBytes, 0600); err != nil {
						t.Fatal(err)
					}
				case "unknown claim field":
					claim, err := root.ReadFile(claimName)
					if err != nil {
						t.Fatal(err)
					}
					claim = append([]byte(`{"unknown":true,`), claim[1:]...)
					sum := sha256.Sum256(claim)
					g.ClaimSHA256 = hex.EncodeToString(sum[:])
					if err := root.WriteFile(claimName, claim, 0600); err != nil {
						t.Fatal(err)
					}
				}
				raw, sig := signBootFixture(t, g, key)
				if err := root.WriteFile("host.boot.authorization.json", raw, 0600); err != nil {
					t.Fatal(err)
				}
				if err := root.WriteFile("host.boot.authorization.sig", sig, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if proof, records, err := loadEnrolledBoot(root, pin, at.Add(time.Hour)); err != errBootAuthorization || proof != nil || records != nil {
				t.Fatal("broken provenance accepted", fault)
			}
		})
	}
}

func TestEnrolledBootPublicEntryRefusesCanceledOrMissingRoot(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, at := range []context.Context{ctx, context.Background()} {
		observed, err := InspectEnrolledBoot(at, nil, nil, "0.1.1", strings.Repeat("a", 64))
		if err != errBootAuthorization || observed.Schema != "" {
			t.Fatal("invalid host acquired observation")
		}
	}
}
