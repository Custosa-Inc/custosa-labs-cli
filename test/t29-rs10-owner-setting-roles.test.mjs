/* T29 RS10 follow-up (P2 C1020 low 1, P3 C1089): a setting whose words name a role other than the row's person (staff,
 * admin, clinician, provider, an author or editor, an audit or system actor, a tenant or team, a selected or viewed
 * patient) reads as nothing, as before RS10, even when it ends in a person word. The stems follow core's
 * access.NOT_OWNER, matched as word starts; a signed-in user (signed_in_user_id) is still the session's user. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseExpression, policyFields, sessionValue } from "../lib/inspector/policyexpr.mjs";

const setting = (key) => `current_setting('${key}'::text, true)`;
const value = (key) => sessionValue(parseExpression(setting(key)));
const USER = { kind: "user", trust: "unknown" };

// P2 C1020's 17, then more of the same stems
const ROLES = ["app.staff_user_id", "app.admin_user_id", "app.clinician_user_id", "app.provider_user_id",
  "app.created_by_user_id", "app.updated_by_user", "app.audit_user", "app.migration_user", "app.db_user",
  "app.system_user", "app.anonymous_user", "app.service_principal", "app.tenant_user_id", "app.org_owner_id",
  "app.team_member_id", "app.selected_patient_id", "app.viewing_patient_id",
  "app.author_user_id", "app.assigned_user_id", "app.reviewer_user_id", "app.approver_user_id", "app.doctor_user_id",
  "app.nurse_user_id", "app.employee_user", "app.practitioner_user_id", "app.organization_owner", "app.clinic_owner_id",
  "app.workspace_owner_id", "app.company_owner", "app.hospital_user", "app.facility_user_id", "app.practice_owner",
  "app.modified_by_user", "app.recipient_user_id", "app.sender_user_id", "app.signer_user_id", "app.target_user_id",
  "app.impersonated_user_id", "app.current_admin_user_id"];
// still the user
const PERSON = ["app.current_user_login", "app.principal", "app.demo_user_id", "app.user_sub", "app.login_email",
  "app.current_actor_id", "app.current_patient_id", "app.member_id", "app.owner", "app.integrity_owner",
  "app.signed_in_user_id", "app.current_owner_uuid", "app.person_key", "myapp.current_user_email"];

test("a setting naming another role reads as nothing", () => {
  for (const k of ROLES) assert.equal(value(k), null, k);
});

test("a setting naming the row's person still reads as the user", () => {
  for (const k of PERSON) assert.deepEqual(value(k), USER, k);
});

test("the fixed list is unchanged, whatever a role word elsewhere in the setting's name", () => {
  for (const k of ["app.user_id", "app.current_user_id", "app.current_user", "admin.user_id", "staff.current_user_id"]) {
    assert.deepEqual(value(k), USER, k);
  }
});

test("a staff comparison has no owner comparison", () => {
  const f = policyFields({ command: "select", using: `(assigned_staff_id = (${setting("app.staff_user_id")})::uuid)`, check: null });
  assert.equal(f.owner_comparison, false);
  assert.equal(f.tenant_comparison, false);
});
