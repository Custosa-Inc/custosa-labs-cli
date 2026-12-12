/* T29 RS10 (T29-P3-C1082, C1085): a custom setting names the session's user when its last key ends in a person word,
 * not only when it is one of a fixed list (sub, uid, user_id, userid, current_user_id, current_user). A leading
 * current_ and trailing id, uuid, sub, login, email or key words are dropped first: app.current_user_login,
 * app.principal, app.demo_user_id, app.user_sub, app.current_actor_id, app.current_patient_id. A scope id (board_id,
 * property_id, user_fleet_id) and a role or flag (current_user_role, is_admin) still name nothing, and a tenant key
 * stays a tenant. The trust stays unknown, so such a comparison is never a trusted owner. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseExpression, policyFields, sessionValue, usingBranches } from "../lib/inspector/policyexpr.mjs";

const setting = (key) => `current_setting('${key}'::text, true)`;
const value = (key) => sessionValue(parseExpression(setting(key)));
const USER = { kind: "user", trust: "unknown" };

const PERSON = ["app.current_user_login", "app.principal", "app.demo_user_id", "app.user_sub", "app.login_email",
  "app.current_actor_id", "app.current_patient_id", "app.member_id", "app.owner", "app.current_owner_uuid",
  "app.subject", "app.person_key", "app.user", "myapp.current_user_email", "APP.Current_Actor_Id"];
const NOT_PERSON = ["app.board_id", "app.property_id", "app.user_fleet_id", "app.current_user_role", "app.is_admin",
  "app.current_community_did", "app.session_id", "app.current_user_agent", "app.current_ip", "app.id",
  "app.current", "app.current_id", "app.user_count", "app.owner_role", "app.users_table", "block_size"];

test("a setting whose last key ends in a person word is the user, of unknown trust", () => {
  for (const k of PERSON) assert.deepEqual(value(k), USER, k);
});

test("scope ids, roles and flags still name nothing", () => {
  for (const k of NOT_PERSON) assert.equal(value(k), null, k);
});

test("the fixed list and the tenant keys read as before", () => {
  for (const k of ["app.user_id", "app.current_user_id", "app.current_user", "app.uid", "app.sub", "app.userid"]) {
    assert.deepEqual(value(k), USER, k);
  }
  assert.deepEqual(value("app.tenant_id"), { kind: "tenant", trust: "unknown" });
  assert.deepEqual(value("app.account_id"), { kind: "tenant", trust: "unknown" });
  assert.deepEqual(value("request.jwt.claim.sub"), { kind: "user", trust: "trusted" });
  // a per-header or per-cookie setting is the caller's own, whatever its word
  assert.deepEqual(value("request.header.user_login"), { kind: "user", trust: "untrusted" });
  assert.deepEqual(value("request.cookie.current_actor_id"), { kind: "user", trust: "untrusted" });
});

test("a policy comparing a column with such a setting has an owner comparison of unknown trust", () => {
  for (const k of ["app.principal", "app.current_user_login", "app.current_patient_id"]) {
    const f = policyFields({ command: "select", using: `(owner_id = (${setting(k)})::uuid)`, check: null });
    assert.equal(f.owner_comparison, true, k);
    assert.equal(f.owner_using, true, k);
    assert.equal(f.owner_required, true, k);
    assert.equal(f.owner_source_untrusted, "not_read", k);
    assert.equal(f.tenant_comparison, false, k);
    assert.deepEqual(usingBranches(`(owner_id = (${setting(k)})::uuid)`, "notes"), ["owner"], k);
  }
  const f = policyFields({ command: "select", using: `(board_id = (${setting("app.board_id")})::uuid)`, check: null });
  assert.equal(f.owner_comparison, false);
  assert.equal(f.tenant_comparison, false);
});

test("a person-word setting reads exactly as app.current_user_id does, in every shape", () => {
  const shapes = (s) => [
    `(patient_id = (${s})::uuid)`,
    `((patient_id = (${s})::uuid) OR (EXISTS ( SELECT 1 FROM private.staff_members m WHERE (m.user_id = (${s})::uuid))))`,
    `((clinic_id IS NOT NULL) AND (patient_id = (${s})::uuid))`,
    `(patient_id <> (${s})::uuid)`,
  ];
  const bs = shapes(setting("app.current_user_id"));
  for (const k of ["app.current_patient_id", "app.principal"]) {
    const as = shapes(setting(k));
    for (let i = 0; i < as.length; i++) {
      for (const command of ["select", "insert", "update", "all"]) {
        const pick = (x) => [command === "insert" ? null : x, command === "select" ? null : x];
        const [using, check] = pick(as[i]), [usingB, checkB] = pick(bs[i]);
        const got = policyFields({ command, using, check });
        assert.deepEqual(got, policyFields({ command, using: usingB, check: checkB }), `${k} ${command} ${as[i]}`);
        // the shapes are read, so the compare isn't two not_reads: = gives true, <> gives false
        assert.equal(got.owner_comparison, i < 3, `${k} ${command} ${as[i]}`);
      }
      assert.deepEqual(usingBranches(as[i], "patients"), usingBranches(bs[i], "patients"), as[i]);
    }
  }
});
