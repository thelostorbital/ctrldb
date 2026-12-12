// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
// Fixed mongosh catalog entry. The host runner must verify its signed catalog,
// hold the host lock, and durably claim the step before invocation.
// Return one completion promise when evaluated as a mongosh script file.
(async () => {
  class Refusal extends Error {
    constructor(code, reason) { super(reason); this.code = code; }
  }
  const script = 'mdb-rs-init';
  let code = 1;
  const result = { schema: "HostScriptResultV1", script, ok: false, mutationAttempted: false, outcome: "refused" };
  const localURI = "mongodb://127.0.0.1:27017/admin?directConnection=true&tls=true&tlsCAFile=/ca.pem&serverSelectionTimeoutMS=5000&connectTimeoutMS=5000&socketTimeoutMS=15000";
  const env = process.env;
  function currentApproval() {
    const value = env.MDB_OPERATION_EXPIRES_AT;
    const expiry = Date.parse(value);
    const remaining = expiry - Date.now();
    if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value) || !Number.isFinite(expiry) || new Date(expiry).toISOString().replace(".000Z", "Z") !== value || remaining <= 0 || remaining > 5400000) {
      throw new Refusal(10, "approval_expired_or_invalid");
    }
  }
  function validateEnvironment(secrets) {
    const allowed = new Set(["MDB_REPLICA_SET", "MDB_MEMBER_DNS", "MDB_OPERATION_ID", "MDB_OPERATION_EXPIRES_AT", ...secrets]);
    if (Object.keys(env).some(key => key.startsWith("MDB_") && !allowed.has(key))) throw new Refusal(10, "unexpected_parameter");
    if (!/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(env.MDB_REPLICA_SET || "") || !/^op-[0-9a-f]{16}$/.test(env.MDB_OPERATION_ID || "")) throw new Refusal(10, "invalid_identity");
    const name = env.MDB_MEMBER_DNS;
    if (typeof name !== "string" || name.length > 253 || !name.includes(".") || !/[a-z]/.test(name) || !name.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) throw new Refusal(10, "invalid_member_dns");
    for (const secret of secrets) if (!/^[A-Za-z0-9_-]{43}$/.test(env[secret] || "")) throw new Refusal(10, "invalid_secret_input");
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
    validateEnvironment([]);
    const admin = (await connect(localURI)).getSiblingDB("admin");
    let status;
    try { status = await admin.runCommand({ replSetGetStatus: 1 }); }
    catch (error) { if (error.code === 94) status = { ok: 0, code: 94 }; else throw error; }
    if (status.ok === 1) throw new Refusal(12, "replica_already_initialized");
    if (status.ok !== 0 || status.code !== 94) throw new Refusal(12, "replica_state_unknown");
    currentApproval();
    result.mutationAttempted = true;
    const initiated = await admin.runCommand({ replSetInitiate: { _id: env.MDB_REPLICA_SET, members: [{ _id: 0, host: env.MDB_MEMBER_DNS + ":27017", priority: 1, votes: 1 }] } });
    if (initiated.ok !== 1) throw new Refusal(11, "initiation_unverified");
    let ready = false;
    for (let attempt = 0; attempt < 60; attempt++) {
      currentApproval();
      const hello = await admin.runCommand({ hello: 1 });
      if (hello.ok !== 1) throw new Refusal(11, "primary_observation_failed");
      if (hello.setName !== undefined && hello.setName !== env.MDB_REPLICA_SET) throw new Refusal(11, "replica_identity_changed");
      if (hello.isWritablePrimary === true) { await requirePrimary(admin); ready = true; break; }
      await sleep(1000);
    }
    if (!ready) throw new Refusal(11, "primary_timeout");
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
