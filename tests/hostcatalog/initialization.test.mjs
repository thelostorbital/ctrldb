// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import vm from "node:vm";

const ids = ["mdb-rs-init", "mdb-root-init", "mdb-pbm-init"];
const sources = new Map(await Promise.all(ids.map(async id => [id, await readFile(new URL(`../../internal/hostcatalog/scripts/${id}.js`, import.meta.url), "utf8")])));
function environment(id) {
  const env = { MDB_REPLICA_SET: "exampleRS", MDB_MEMBER_DNS: "db.example.internal", MDB_OPERATION_ID: "op-0123456789abcdef", MDB_OPERATION_EXPIRES_AT: new Date(Date.now() + 120000).toISOString().replace(/\.\d{3}Z$/, "Z") };
  return env;
}
async function execute(id, options = {}) {
  const env = { ...environment(id), ...options.env };
  const calls = []; const output = []; const users = new Map(); const roles = new Map();
  let initialized = id !== "mdb-rs-init" || options.existingReplica;
  let exitCode; let connections = 0; let authentications = 0; let authenticated = false;
  const member = env.MDB_MEMBER_DNS + ":27017";
  const admin = {
    getSiblingDB(name) { assert.equal(name, "admin"); return this; },
    async auth(value) {
      calls.push({ auth: value.user, mechanism: value.mechanism }); authentications++;
      const result = Object.hasOwn(options, "authResult") ? options.authResult : { ok: options.authFailure || options.authFailureAt === authentications ? 0 : 1 };
      authenticated = result?.ok === 1;
      return result;
    },
    async runCommand(value) {
      const command = JSON.parse(JSON.stringify(value)); calls.push(command);
      if (options.throwAt && Object.hasOwn(command, options.throwAt)) throw new Error(`secret=${env.MDB_ROOT_PASSWORD}`);
      if (options.writeConcernErrorAt && Object.hasOwn(command, options.writeConcernErrorAt)) return { ok: 1, writeConcernError: { code: 64, errmsg: "synthetic timeout" } };
      if (command.create) {
        assert.equal(command.create, "pbmConfig");
        if (options.existingCollection) return { ok: 0, code: 48 };
        if (options.expireAfterCollection) env.MDB_OPERATION_EXPIRES_AT = "2000-01-01T00:00:00Z";
        return { ok: 1 };
      }
      if (command.createIndexes) {
        assert.deepEqual(command.indexes, [{ key: { profile: 1 }, name: "ctrldb_default_profile", unique: true }]);
        assert.equal(command.commitQuorum, "votingMembers");
        return { ok: 1 };
      }
      if (command.listIndexes) {
        const indexes = [{ v: 2, key: { _id: 1 }, name: "_id_" }, { v: 2, key: { profile: 1 }, name: "ctrldb_default_profile", unique: true, ...options.indexDrift }];
        return { ok: 1, cursor: { ns: "admin.pbmConfig", id: options.openIndexCursor ? 42 : 0, firstBatch: indexes } };
      }
      if (command.hello) return { ok: 1, setName: options.wrongSet ? "foreign" : env.MDB_REPLICA_SET, isWritablePrimary: !options.noPrimary, hosts: [member] };
      if (command.replSetGetStatus) return initialized ? { ok: 1, set: env.MDB_REPLICA_SET, myState: 1, members: options.extraMember ? [{}, {}] : [{ name: member, self: true, state: 1, health: 1 }] } : { ok: 0, code: 94 };
      if (command.replSetInitiate) { initialized = true; return { ok: 1 }; }
      if (command.createRole) { roles.set(command.createRole, { role: command.createRole, db: "admin", roles: command.roles, privileges: command.privileges }); if (options.expireAfterRole) env.MDB_OPERATION_EXPIRES_AT = "2000-01-01T00:00:00Z"; return { ok: 1 }; }
      if (command.createUser) {
        // The real localhost exception cannot set authentication restrictions.
        if (!authenticated && Object.hasOwn(command, "authenticationRestrictions")) throw Object.assign(new Error("Unauthorized"), { code: 13 });
        users.set(command.createUser, { user: command.createUser, db: "admin", roles: command.roles, mechanisms: command.mechanisms, authenticationRestrictions: command.authenticationRestrictions, customData: command.customData });
        if (options.expireAfterUser) env.MDB_OPERATION_EXPIRES_AT = "2000-01-01T00:00:00Z";
        if (options.rootIdentityDrift) users.get(command.createUser).customData = { ctrldbOperation: "foreign" };
        return { ok: 1 };
      }
      if (command.updateUser) {
        assert.equal(authenticated, true);
        assert.equal(command.updateUser, "rootAdmin");
        const user = users.get(command.updateUser); assert.ok(user);
        if (!options.missingRestriction) user.authenticationRestrictions = command.authenticationRestrictions;
        return { ok: 1 };
      }
      if (command.usersInfo) return { ok: 1, users: options.badPostcondition && users.size ? [] : users.has(command.usersInfo.user) ? [users.get(command.usersInfo.user)] : options.existingUser ? [{}] : [] };
      if (command.rolesInfo) return { ok: 1, roles: roles.has(command.rolesInfo.role) ? [roles.get(command.rolesInfo.role)] : options.existingRole ? [{}] : [] };
      throw new Error("unexpected command");
    }
  };
  let closed = 0; let statReads = 0;
  const secretFiles = { "/run/secrets/root-password": "r".repeat(43), "/run/secrets/pbm-password": "p".repeat(43), ...options.secretFiles };
  const fs = {
    constants: { O_RDONLY: 0, O_NOFOLLOW: 256, O_NONBLOCK: 512 },
    openSync(path, flags) { assert.equal(flags, 768); if (!Object.hasOwn(secretFiles, path) || options.secretOpenFailure) throw new Error("synthetic-secret-path-error"); return path; },
    fstatSync(path) { statReads++; return { isFile: () => !options.secretNotRegular, size: Buffer.byteLength(secretFiles[path]), mode: 0o100400, uid: 10001, gid: 10001, nlink: 1, ino: 42, dev: 7, mtimeMs: options.secretDrift ? statReads : 1, ctimeMs: 1, ...options.secretStat }; },
    readSync(path, bytes) { const data = Buffer.from(secretFiles[path]); data.copy(bytes); return Math.min(data.length, bytes.length); },
    closeSync() { closed++; }
  };
  const context = vm.createContext({ Buffer, require(name) { assert.equal(name, "fs"); return fs; }, process: { env }, print(value) { output.push(value); }, quit(code) { exitCode = code; }, async sleep() {}, async connect(uri) { connections++; assert.equal(uri.includes("tls=true"), true); assert.equal(uri.includes("127.0.0.1:27017"), true); assert.equal(uri.includes("@"), false); return admin; } });
  // Evaluate the shipped file unchanged: a test-only async wrapper hid a real
  // mongosh --file parse failure from top-level await.
  const completion = new vm.Script(sources.get(id), { filename: `${id}.js` }).runInContext(context, { timeout: 2000 });
  assert.equal(typeof completion?.then, "function");
  await completion;
  assert.equal(output.length, 1);
  assert.equal(output[0].includes("r".repeat(43)), false);
  assert.equal(output[0].includes("p".repeat(43)), false);
  return { result: JSON.parse(output[0]), calls, exitCode, connections, closed };
}
const mutations = calls => calls.filter(c => c.replSetInitiate || c.createUser || c.createRole || c.updateUser || c.create || c.createIndexes);
for (const id of ids) {
  test(`${id}: validates inputs before connecting`, async () => {
    for (const env of [{ MDB_MEMBER_DNS: "127.0.0.1" }, { MDB_MEMBER_DNS: "db.example.internal;command" }, { MDB_REPLICA_SET: "rs;command" }, { MDB_OPERATION_ID: "foreign" }, { MDB_OPERATION_EXPIRES_AT: "2000-01-01T00:00:00Z" }, { MDB_UNKNOWN: "untrusted" }]) {
      const got = await execute(id, { env }); assert.equal(got.exitCode, 10); assert.equal(got.connections, 0); assert.equal(got.result.mutationAttempted, false);
    }
  });
  test(`${id}: succeeds with verified synthetic state`, async () => {
    const got = await execute(id); assert.equal(got.exitCode, 0); assert.equal(got.result.outcome, "verified"); assert.equal(got.result.mutationAttempted, true);
    assert.equal(mutations(got.calls).length, id === "mdb-rs-init" ? 1 : id === "mdb-pbm-init" ? 4 : 2);
    for (const c of got.calls.filter(c => c.createUser)) {
      assert.deepEqual(c.roles.map(role => role.role).sort(), c.createUser === "rootAdmin" ? ["root"] : ["backup", "clusterMonitor", "pbmAnyAction", "readWrite", "restore"]);
      assert.equal(c.roles.every(role => role.db === "admin"), true);
      assert.deepEqual(c.mechanisms, ["SCRAM-SHA-256"]);
      assert.deepEqual(c.authenticationRestrictions, c.createUser === "rootAdmin" ? undefined : [{ clientSource: ["127.0.0.1/32"] }]);
      assert.deepEqual(c.writeConcern, { w: "majority", wtimeout: 10000 });
    }
  });
  test(`${id}: ambiguous mutation is never retried and hides provider errors`, async () => {
    const command = id === "mdb-rs-init" ? "replSetInitiate" : id === "mdb-root-init" ? "createUser" : "create";
    const got = await execute(id, { throwAt: command }); assert.equal(got.exitCode, 1); assert.equal(got.result.outcome, "requires_investigation"); assert.equal(got.result.reason, "runtime_failure"); assert.equal(mutations(got.calls).length, 1);
  });
}
// The host may approve a session up to 45 minutes ahead (hostsession.MaxDuration);
// live attempt 107 was refused at 36.7 minutes by a stale 30-minute bound.
for (const id of ids) {
  test(`${id}: accepts the full host session window and refuses beyond it`, async () => {
    const at = minutes => new Date(Date.now() + minutes * 60000).toISOString().replace(/\.\d{3}Z$/, "Z");
    const within = await execute(id, { env: { MDB_OPERATION_EXPIRES_AT: at(44) } }); assert.equal(within.exitCode, 0); assert.equal(within.result.outcome, "verified");
    const beyond = await execute(id, { env: { MDB_OPERATION_EXPIRES_AT: at(46) } }); assert.equal(beyond.exitCode, 10); assert.equal(beyond.connections, 0); assert.equal(beyond.result.reason, "approval_expired_or_invalid");
  });
}
test("existing replica set is refused without mutation", async () => { const got = await execute("mdb-rs-init", { existingReplica: true }); assert.equal(got.exitCode, 12); assert.equal(mutations(got.calls).length, 0); });
test("replica initiation bounds primary wait", async () => { const got = await execute("mdb-rs-init", { noPrimary: true }); assert.equal(got.exitCode, 11); assert.equal(got.result.reason, "primary_timeout"); assert.equal(got.calls.filter(c => c.hello).length, 60); });
for (const id of ["mdb-root-init", "mdb-pbm-init"]) {
  test(`${id}: wrong or additional member prevents writes`, async () => { for (const options of [{ wrongSet: true }, { extraMember: true }]) { const got = await execute(id, options); assert.equal(got.exitCode, 10); assert.equal(mutations(got.calls).length, 0); } });
  test(`${id}: successful write without verified identity remains blocked`, async () => { const got = await execute(id, { badPostcondition: true }); assert.equal(got.exitCode, 11); assert.equal(got.result.outcome, "requires_investigation"); });
}
test("PBM pre-existing role or user is never adopted", async () => { for (const options of [{ existingRole: true }, { existingUser: true }]) { const got = await execute("mdb-pbm-init", options); assert.equal(got.exitCode, 12); assert.equal(mutations(got.calls).length, 0); } });

test("approval expiry after PBM role creation prevents the second write", async () => {
  const got = await execute("mdb-pbm-init", { expireAfterRole: true });
  assert.equal(got.exitCode, 10); assert.equal(got.result.reason, "approval_expired_or_invalid"); assert.equal(got.result.outcome, "requires_investigation"); assert.equal(mutations(got.calls).length, 3);
});

test("root bootstrap authenticates and verifies its identity before restricting the original user", async () => {
  const got = await execute("mdb-root-init");
  assert.equal(got.exitCode, 0); assert.equal(got.connections, 2);
  const commands = got.calls.filter(c => c.createUser || c.auth || c.usersInfo || c.updateUser);
  assert.deepEqual(commands.map(c => c.createUser ? "create" : c.auth ? "auth" : c.usersInfo ? "inspect" : "restrict"), ["create", "auth", "inspect", "restrict", "auth", "inspect"]);
  const update = commands.find(c => c.updateUser);
  assert.deepEqual(update, { updateUser: "rootAdmin", authenticationRestrictions: [{ clientSource: ["127.0.0.1/32"] }], writeConcern: { w: "majority", wtimeout: 10000 } });
});

test("root bootstrap refuses further mutation after identity drift or approval expiry", async () => {
  for (const options of [{ rootIdentityDrift: true }, { expireAfterUser: true }]) {
    const got = await execute("mdb-root-init", options);
    assert.notEqual(got.exitCode, 0); assert.equal(got.result.outcome, "requires_investigation");
    assert.equal(mutations(got.calls).length, 1);
  }
});

test("root restriction failure or unverified fresh login preserves incomplete status without retry", async () => {
  for (const options of [{ throwAt: "updateUser" }, { missingRestriction: true }, { authFailureAt: 2 }]) {
    const got = await execute("mdb-root-init", options);
    assert.notEqual(got.exitCode, 0); assert.equal(got.result.outcome, "requires_investigation");
    assert.equal(got.calls.filter(c => c.updateUser).length, 1);
    assert.equal(mutations(got.calls).length, 2);
  }
});
for (const id of ["mdb-root-init", "mdb-pbm-init"]) test(`${id}: legacy password environment input never opens a connection`, async () => {
  const got = await execute(id, { env: { MDB_ROOT_PASSWORD: "invalid\npassword" } }); assert.equal(got.exitCode, 10); assert.equal(got.connections, 0);
});

for (const id of ["mdb-root-init", "mdb-pbm-init"]) {
  test(`${id}: reads only fixed private credential files`, async () => {
    const got = await execute(id);
    assert.equal(got.exitCode, 0);
    assert.equal(got.closed, id === "mdb-root-init" ? 1 : 2);
    const passwords = got.calls.filter(c => c.createUser).map(c => c.pwd);
    assert.deepEqual(passwords, [id === "mdb-root-init" ? "r".repeat(43) : "p".repeat(43)]);
  });
  test(`${id}: unsafe secret files refuse before connecting`, async () => {
    for (const options of [
      { secretOpenFailure: true }, { secretNotRegular: true }, { secretDrift: true },
      { secretStat: { uid: 0 } }, { secretStat: { gid: 0 } },
      { secretStat: { mode: 0o100440 } }, { secretStat: { mode: 0o104400 } },
      { secretStat: { nlink: 2 } },
      { secretFiles: { "/run/secrets/root-password": "short" } },
      { secretFiles: { "/run/secrets/root-password": "x".repeat(42) + "\n" } }
    ]) {
      const got = await execute(id, options);
      assert.equal(got.exitCode, 10); assert.equal(got.connections, 0);
      assert.equal(got.result.reason, "invalid_secret_input");
      assert.equal(got.result.mutationAttempted, false);
    }
  });
  test(`${id}: refuses even valid credentials injected through environment`, async () => {
    const got = await execute(id, { env: { MDB_ROOT_PASSWORD: "r".repeat(43) } });
    assert.equal(got.exitCode, 10); assert.equal(got.connections, 0);
    assert.equal(got.result.reason, "unexpected_parameter");
  });
}

for (const id of ["mdb-root-init", "mdb-pbm-init"]) test(`${id}: authentication requires an explicit successful mongosh result`, async () => {
  for (const authResult of [null, undefined, 0, 1, {}, { ok: 0 }, { ok: "1" }, { ok: true }]) {
    const got = await execute(id, { authResult });
    assert.notEqual(got.exitCode, 0);
    assert.equal(got.result.reason, id === "mdb-root-init" ? "root_authentication_unverified" : "root_authentication_failed");
    assert.equal(mutations(got.calls).length, id === "mdb-root-init" ? 1 : 0);
    assert.equal(got.calls.some(call => call.usersInfo), false);
  }
});


test("PBM collection creation conflicts stop before index or identity writes", async () => {
  const got = await execute("mdb-pbm-init", { existingCollection: true });
  assert.equal(got.result.outcome, "requires_investigation");
  assert.equal(got.result.reason, "pbm_collection_unverified");
  assert.equal(mutations(got.calls).length, 1);
});

test("PBM ambiguous majority acknowledgement never authorizes the next write", async () => {
  for (const [command, count] of [["create", 1], ["createIndexes", 2], ["createRole", 3], ["createUser", 4]]) {
    const got = await execute("mdb-pbm-init", { writeConcernErrorAt: command });
    assert.equal(got.exitCode, 11);
    assert.equal(got.result.outcome, "requires_investigation");
    assert.equal(mutations(got.calls).length, count);
  }
});

test("PBM unsafe or incomplete index evidence prevents identity creation", async () => {
  for (const options of [{ openIndexCursor: true }, ...[{ unique: false }, { sparse: true }, { partialFilterExpression: { profile: { $exists: true } } }, { collation: { locale: "en" } }, { key: { profile: -1 } }, { v: 1 }].map(indexDrift => ({ indexDrift }))]) {
    const got = await execute("mdb-pbm-init", options);
    assert.equal(got.exitCode, 11);
    assert.equal(got.result.reason, "pbm_indexes_unverified");
    assert.equal(mutations(got.calls).length, 2);
  }
});

test("PBM collection creation does not extend expired approval", async () => {
  const got = await execute("mdb-pbm-init", { expireAfterCollection: true });
  assert.equal(got.exitCode, 10);
  assert.equal(got.result.outcome, "requires_investigation");
  assert.equal(mutations(got.calls).length, 1);
});

for (const command of ["createUser", "updateUser"]) {
  test(`root bootstrap stops immediately on ${command} write-concern uncertainty`, async () => {
    const got = await execute("mdb-root-init", { writeConcernErrorAt: command });
    assert.equal(got.exitCode, 11);
    assert.equal(got.result.outcome, "requires_investigation");
    assert.equal(got.result.reason, command === "createUser" ? "root_creation_unverified" : "root_identity_unverified");
    assert.equal(Object.hasOwn(got.calls.at(-1), command), true);
    assert.equal(got.calls.filter(c => Object.hasOwn(c, command)).length, 1);
  });
}
