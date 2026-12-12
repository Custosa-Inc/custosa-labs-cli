/* T29 RS9 (T29-P3-C1098, C1099): `nullif(<session value>, '')` is looked through, so `col = nullif(current_setting('x',
 * true), '')::uuid` reads as `col = current_setting('x', true)::uuid` does. nullif(s, '') is s, or NULL when s is empty,
 * and a NULL compared with = keeps no row, so the two keep the same rows whenever s is set; the trust is s's own. On
 * C1099's real-world sample this one idiom was 243 of 484 not_read expressions. Only that shape: a non-empty second
 * argument, coalesce, or another arity stays not_read. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { policyFields, sessionValue, parseExpression, usingBranches } from "../lib/inspector/policyexpr.mjs";

const fields = (using, command = "select") => policyFields({ command, using, check: null });
const both = (using, check, command) => policyFields({ command, using, check });

// [with nullif, the same without it]
const PAIRS = [
  ["(tenant_id = (NULLIF(current_setting('app.tenant_id'::text, true), ''::text))::uuid)",
    "(tenant_id = (current_setting('app.tenant_id'::text, true))::uuid)"],
  ["(user_id = (NULLIF(current_setting('app.current_user_id'::text, true), ''::text))::uuid)",
    "(user_id = (current_setting('app.current_user_id'::text, true))::uuid)"],
  ["(org_id = NULLIF(current_setting('request.jwt.claim.org_id'::text, true), ''::text))",
    "(org_id = current_setting('request.jwt.claim.org_id'::text, true))"],
  ["(user_id = (NULLIF(current_setting('request.jwt.claim.sub'::text, true), ''::text))::uuid)",
    "(user_id = (current_setting('request.jwt.claim.sub'::text, true))::uuid)"],
  ["((user_id)::text = NULLIF((auth.uid())::text, ''::text))", "((user_id)::text = (auth.uid())::text)"],
  ["(tenant_id = (pg_catalog.nullif(current_setting('app.tenant_id'::text, true), ''::text))::uuid)",
    "(tenant_id = (current_setting('app.tenant_id'::text, true))::uuid)"],
  // the raw migration spelling
  ["tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid", "tenant_id = current_setting('app.tenant_id', true)::uuid"],
  ["(tenant_id = (NULLIF(current_setting('app.tenant_id'::text, true), ''::text))::uuid) AND (deleted_at IS NULL)",
    "(tenant_id = (current_setting('app.tenant_id'::text, true))::uuid) AND (deleted_at IS NULL)"],
  ["(tenant_id = ANY (ARRAY[(NULLIF(current_setting('app.tenant_id'::text, true), ''::text))::uuid]))",
    "(tenant_id = ANY (ARRAY[(current_setting('app.tenant_id'::text, true))::uuid]))"],
];

test("nullif(<session value>, '') reads as the session value, in every command", () => {
  for (const [a, b] of PAIRS) {
    for (const command of ["select", "insert", "update", "delete", "all"]) {
      const using = command === "insert" ? null : a, check = command === "select" || command === "delete" ? null : a;
      const usingB = command === "insert" ? null : b, checkB = command === "select" || command === "delete" ? null : b;
      assert.deepEqual(both(using, check, command), both(usingB, checkB, command), `${command} ${a}`);
    }
    assert.deepEqual(usingBranches(a, "t"), usingBranches(b, "t"), a);
  }
});

test("the pairs are read, not two not_reads", () => {
  assert.equal(fields(PAIRS[0][0]).tenant_comparison, true);
  assert.equal(fields(PAIRS[1][0]).owner_comparison, true);
  assert.equal(fields(PAIRS[3][0]).owner_source_untrusted, false);
  assert.equal(fields(PAIRS[4][0]).owner_comparison, true);
});

test("only nullif with an empty-string second argument and two arguments is looked through", () => {
  const not = [
    "(tenant_id = (NULLIF(current_setting('app.tenant_id'::text, true), 'none'::text))::uuid)",
    "(tenant_id = (COALESCE(current_setting('app.tenant_id'::text, true), ''::text))::uuid)",
    "(tenant_id = (NULLIF(current_setting('app.tenant_id'::text, true), (other_col)::text))::uuid)",
    "(tenant_id = (\"nullif\"(current_setting('app.tenant_id'::text, true), ''::text))::uuid)",
    "(tenant_id = (myschema.nullif(current_setting('app.tenant_id'::text, true), ''::text))::uuid)",
  ];
  for (const e of not) assert.notEqual(fields(e).tenant_comparison, true, e);
  // nullif around the row's column isn't a session value
  assert.notEqual(fields("(NULLIF((tenant_id)::text, ''::text) = current_setting('app.tenant_id'::text, true))").tenant_comparison, true);
});

test("sessionValue sees through it and keeps the inner value's trust", () => {
  const sv = (e) => sessionValue(parseExpression(e));
  assert.deepEqual(sv("NULLIF(current_setting('app.tenant_id'::text, true), ''::text)"), { kind: "tenant", trust: "unknown" });
  assert.deepEqual(sv("NULLIF(current_setting('request.jwt.claim.sub'::text, true), ''::text)"), { kind: "user", trust: "trusted" });
  assert.deepEqual(sv("NULLIF(current_setting('request.header.x-user-id'::text, true), ''::text)"), sv("current_setting('request.header.x-user-id'::text, true)"));
  assert.equal(sv("NULLIF(current_setting('app.board_id'::text, true), ''::text)"), null);
});
