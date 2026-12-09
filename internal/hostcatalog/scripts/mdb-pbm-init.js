// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
// Fixed mongosh catalog entry. The host runner must verify its signed catalog,
// hold the host lock, and durably claim the step before invocation.
// Return one completion promise when evaluated as a mongosh script file.
(async () => {
  class Refusal extends Error {
    constructor(code, reason) { super(reason); this.code = code; }
  }
  const script = 'mdb-pbm-init';
  let code = 1;
  const result = { schema: "HostScriptResultV1", script, ok: false, mutationAttempted: false, outcome: "refused" };
  const localURI = "mongodb://127.0.0.1:27017/admin?directConnection=true&tls=true&tlsCAFile=/ca.pem&serverSelectionTimeoutMS=5000&connectTimeoutMS=5000&socketTimeoutMS=15000";
  const env = process.env;
  const credentials = Object.create(null);
  function readSecret(name) {
    const paths = { MDB_ROOT_PASSWORD: "/run/secrets/root-password", MDB_PBM_PASSWORD: "/run/secrets/pbm-password" };
    let fd;
    const fs = require("fs");
    try {
      if (!Object.hasOwn(paths, name) || !Number.isInteger(fs.constants.O_NOFOLLOW) || !Number.isInteger(fs.constants.O_NONBLOCK)) throw new Error();
      fd = fs.openSync(paths[name], fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
      const before = fs.fstatSync(fd);
      if (!before.isFile() || before.size !== 43 || (before.mode & 0o7777) !== 0o400 || before.uid !== 10001 || before.gid !== 10001 || before.nlink !== 1) throw new Error();
      const bytes = Buffer.alloc(44);
      const count = fs.readSync(fd, bytes, 0, bytes.length, 0);
      const after = fs.fstatSync(fd);
      if (count !== 43 || after.size !== before.size || after.mode !== before.mode || after.uid !== before.uid || after.gid !== before.gid || after.nlink !== before.nlink || after.ino !== before.ino || after.dev !== before.dev || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs) throw new Error();
      const value = bytes.subarray(0, count).toString("utf8");
      bytes.fill(0);
      if (!/^[A-Za-z0-9_-]{43}$/.test(value)) throw new Error();
      return value;
    } catch {
      throw new Refusal(10, "invalid_secret_input");
    } finally {
      if (fd !== undefined) fs.closeSync(fd);
    }
  }
  function currentApproval() {
    const value = env.MDB_OPERATION_EXPIRES_AT;
    const expiry = Date.parse(value);
    const remaining = expiry - Date.now();
    if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value) || !Number.isFinite(expiry) || new Date(expiry).toISOString().replace(".000Z", "Z") !== value || remaining <= 0 || remaining > 2700000) {
      throw new Refusal(10, "approval_expired_or_invalid");
    }
  }
  function validateEnvironment(secrets) {
    const allowed = new Set(["MDB_REPLICA_SET", "MDB_MEMBER_DNS", "MDB_OPERATION_ID", "MDB_OPERATION_EXPIRES_AT"]);
    if (Object.keys(env).some(key => key.startsWith("MDB_") && !allowed.has(key))) throw new Refusal(10, "unexpected_parameter");
    if (!/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(env.MDB_REPLICA_SET || "") || !/^op-[0-9a-f]{16}$/.test(env.MDB_OPERATION_ID || "")) throw new Refusal(10, "invalid_identity");
    const name = env.MDB_MEMBER_DNS;
    if (typeof name !== "string" || name.length > 253 || !name.includes(".") || !/[a-z]/.test(name) || !name.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) throw new Refusal(10, "invalid_member_dns");
    currentApproval();
    for (const secret of secrets) credentials[secret] = readSecret(secret);
    currentApproval();
  }
  function localOnly(user) {
    const restrictions = user?.authenticationRestrictions;
    return Array.isArray(restrictions) && restrictions.length === 1 && Array.isArray(restrictions[0].clientSource) && restrictions[0].clientSource.length === 1 && restrictions[0].clientSource[0] === "127.0.0.1/32";
  }
  async function requirePrimary(admin) {
    const hello = await admin.runCommand({ hello: 1 });
    if (hello.ok !== 1 || hello.setName !== env.MDB_REPLICA_SET || hello.isWritablePrimary !== true || !Array.isArray(hello.hosts) || hello.hosts.length !== 1 || hello.hosts[0] !== env.MDB_MEMBER_DNS + ":27017") throw new Refusal(10, "unexpected_replica_identity");
    const status = await admin.runCommand({ replSetGetStatus: 1 });
    if (status.ok !== 1 || status.set !== env.MDB_REPLICA_SET || status.myState !== 1 || !Array.isArray(status.members) || status.members.length !== 1 || status.members[0].name !== env.MDB_MEMBER_DNS + ":27017" || status.members[0].self !== true || status.members[0].state !== 1 || status.members[0].health !== 1) throw new Refusal(10, "unexpected_member_status");
  }
  try {
    validateEnvironment(["MDB_ROOT_PASSWORD", "MDB_PBM_PASSWORD"]);
    const admin = (await connect(localURI)).getSiblingDB("admin");
    if ((await admin.auth({ user: "rootAdmin", pwd: credentials.MDB_ROOT_PASSWORD, mechanism: "SCRAM-SHA-256" }))?.ok !== 1) throw new Refusal(10, "root_authentication_failed");
    await requirePrimary(admin);
    const oldRoles = await admin.runCommand({ rolesInfo: { role: "pbmAnyAction", db: "admin" } });
    const oldUsers = await admin.runCommand({ usersInfo: { user: "pbmUser", db: "admin" }, showCredentials: false, showAuthenticationRestrictions: true });
    if (oldRoles.ok !== 1 || !Array.isArray(oldRoles.roles) || oldRoles.roles.length !== 0 || oldUsers.ok !== 1 || !Array.isArray(oldUsers.users) || oldUsers.users.length !== 0) throw new Refusal(12, "pbm_identity_already_exists_or_unknown");
    currentApproval();
    result.mutationAttempted = true;
    // The unique, non-sparse profile index admits only one default document
    // (missing profile and profile:null both index as null). Create explicitly:
    // never attach these invariants to an existing configuration collection.
    const collection = await admin.runCommand({ create: "pbmConfig", writeConcern: { w: "majority", wtimeout: 10000 } });
    if (collection.ok !== 1 || Object.hasOwn(collection, "writeConcernError")) throw new Refusal(11, "pbm_collection_unverified");
    currentApproval();
    const index = await admin.runCommand({ createIndexes: "pbmConfig", indexes: [{ key: { profile: 1 }, name: "ctrldb_default_profile", unique: true }], commitQuorum: "votingMembers", writeConcern: { w: "majority", wtimeout: 10000 } });
    if (index.ok !== 1 || Object.hasOwn(index, "writeConcernError")) throw new Refusal(11, "pbm_index_unverified");
    const indexes = await admin.runCommand({ listIndexes: "pbmConfig", cursor: { batchSize: 3 } });
    const batch = indexes.cursor?.firstBatch;
    if (indexes.ok !== 1 || indexes.cursor?.ns !== "admin.pbmConfig" || String(indexes.cursor?.id) !== "0" || !Array.isArray(batch) || batch.length !== 2) throw new Refusal(11, "pbm_indexes_unverified");
    const singleton = batch.find(value => value.name === "ctrldb_default_profile");
    const primary = batch.find(value => value.name === "_id_");
    if (!primary || !singleton || singleton.unique !== true || singleton.key?.profile !== 1 || Object.keys(singleton.key).length !== 1 || Object.keys(singleton).some(key => !["v", "key", "name", "unique"].includes(key)) || singleton.v !== 2 || primary.v !== 2 || primary.key?._id !== 1 || Object.keys(primary.key).length !== 1 || Object.keys(primary).some(key => !["v", "key", "name"].includes(key))) throw new Refusal(11, "pbm_indexes_unverified");
    currentApproval();
    const role = await admin.runCommand({ createRole: "pbmAnyAction", privileges: [{ resource: { anyResource: true }, actions: ["anyAction"] }], roles: [], writeConcern: { w: "majority", wtimeout: 10000 } });
    if (role.ok !== 1 || Object.hasOwn(role, "writeConcernError")) throw new Refusal(11, "pbm_role_unverified");
    currentApproval();
    const roles = ["readWrite", "backup", "clusterMonitor", "restore", "pbmAnyAction"].map(role => ({ role, db: "admin" }));
    const created = await admin.runCommand({ createUser: "pbmUser", pwd: credentials.MDB_PBM_PASSWORD, mechanisms: ["SCRAM-SHA-256"], roles, authenticationRestrictions: [{ clientSource: ["127.0.0.1/32"] }], customData: { ctrldbOperation: env.MDB_OPERATION_ID }, writeConcern: { w: "majority", wtimeout: 10000 } });
    if (created.ok !== 1 || Object.hasOwn(created, "writeConcernError")) throw new Refusal(11, "pbm_user_unverified");
    const roleInfo = await admin.runCommand({ rolesInfo: { role: "pbmAnyAction", db: "admin" }, showPrivileges: true });
    const observedRole = roleInfo.roles?.[0];
    if (roleInfo.ok !== 1 || roleInfo.roles.length !== 1 || observedRole.role !== "pbmAnyAction" || observedRole.db !== "admin" || observedRole.roles?.length !== 0 || observedRole.privileges?.length !== 1 || observedRole.privileges[0].resource?.anyResource !== true || observedRole.privileges[0].actions?.length !== 1 || observedRole.privileges[0].actions[0] !== "anyAction") throw new Refusal(11, "pbm_role_identity_unverified");
    const pbm = (await connect(localURI)).getSiblingDB("admin");
    if ((await pbm.auth({ user: "pbmUser", pwd: credentials.MDB_PBM_PASSWORD, mechanism: "SCRAM-SHA-256" }))?.ok !== 1) throw new Refusal(11, "pbm_authentication_unverified");
    const observed = await pbm.runCommand({ usersInfo: { user: "pbmUser", db: "admin" }, showCredentials: false, showAuthenticationRestrictions: true });
    const user = observed.users?.[0];
    if (observed.ok !== 1 || observed.users.length !== 1 || user.user !== "pbmUser" || user.db !== "admin" || user.mechanisms?.length !== 1 || user.mechanisms[0] !== "SCRAM-SHA-256" || user.customData?.ctrldbOperation !== env.MDB_OPERATION_ID || !localOnly(user) || user.roles?.length !== roles.length || !roles.every(role => user.roles.some(actual => actual.role === role.role && actual.db === role.db))) throw new Refusal(11, "pbm_identity_unverified");
    result.ok = true;
    result.outcome = "verified";
    code = 0;
  } catch (error) {
    code = error instanceof Refusal ? error.code : 1;
    result.reason = error instanceof Refusal ? error.message : "runtime_failure";
    result.outcome = result.mutationAttempted ? "requires_investigation" : "refused";
  }
  print(JSON.stringify(result));
  quit(code);
})();
