/* T29 A1 CH-C12-2: an owner or tenant equality under a negation is never an owner or tenant guard. comparisonOf matched
 * `user_id = auth.uid()` wherever it sat, so NOT (user_id = auth.uid()) and (user_id = auth.uid()) IS FALSE, which keep
 * every row but the caller's, read owner_comparison true. Under an odd number of negations (NOT, IS FALSE, IS NOT
 * TRUE, = false, <> true, IS DISTINCT FROM true), or a test that also keeps NULLs (IS NOT FALSE), it is not_read: fail
 * closed, never a pass. An even number reads as it would bare, not required (the existing catalog-v2 pin on
 * NOT (NOT (...)) holds). In a USING branch, an EXISTS membership whose filter holds a negation (NOT, <>, !=,
 * IS DISTINCT FROM, IS FALSE, = false) is not_read, never member_row. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { policyFields, usingBranches } from "../lib/inspector/policyexpr.mjs";

const fields = (using, command = "select") => policyFields({ command, using, check: null });
const TENANT = "((auth.jwt() -> 'app_metadata'::text) ->> 'tenant_id'::text)";

const OWNER_NEGATED = [
  "(NOT (user_id = auth.uid()))",
  "((user_id = auth.uid()) IS FALSE)",
  "((user_id = auth.uid()) = false)",
  "(false = (user_id = auth.uid()))",
  "((user_id = auth.uid()) <> true)",
  "((user_id = auth.uid()) IS NOT TRUE)",
  "((user_id = auth.uid()) IS NOT FALSE)",
  "(NOT (NOT (NOT (user_id = auth.uid()))))",
  "((user_id = auth.uid()) IS DISTINCT FROM true)",
  "((user_id = auth.uid()) IS DISTINCT FROM false)",
  "(NOT ((user_id = auth.uid()) IS NOT DISTINCT FROM true))",
  "((user_id = auth.uid()) IS NULL)",
  "(NOT ((user_id = auth.uid()) AND (deleted_at IS NULL)))",
  "(NOT ((user_id = auth.uid()) OR (deleted_at IS NULL)))",
  "(NOT (user_id IS NOT DISTINCT FROM auth.uid()))",
  "(NOT (NOT (user_id IS DISTINCT FROM auth.uid())))",
  "(NOT CASE WHEN (user_id = auth.uid()) THEN true ELSE false END)",
  "(NOT COALESCE((user_id = auth.uid()), false))",
  "((deleted_at IS NULL) AND (NOT (user_id = auth.uid())))",
  "((user_id = ANY (ARRAY[auth.uid()])) IS FALSE)",
];

for (const using of OWNER_NEGATED) {
  test(`a negated owner equality is no owner guard: ${using}`, () => {
    const p = fields(using);
    assert.notEqual(p.owner_comparison, true);
    assert.notEqual(p.owner_using, true);
    assert.notEqual(p.owner_required, true);
    assert.equal(p.ownerColumn, null);
    assert.notDeepEqual(usingBranches(using, "docs"), ["owner"]);
  });
}

test("NOT, IS FALSE and = false on an owner equality read not_read (fail closed)", () => {
  for (const using of ["(NOT (user_id = auth.uid()))", "((user_id = auth.uid()) IS FALSE)", "((user_id = auth.uid()) = false)",
    "((user_id = auth.uid()) IS NOT TRUE)", "((user_id = auth.uid()) IS NOT FALSE)", "(NOT (NOT (NOT (user_id = auth.uid()))))"]) {
    const p = fields(using);
    assert.equal(p.owner_comparison, "not_read", using);
    assert.equal(p.owner_using, "not_read", using);
  }
});

test("a negated owner equality in WITH CHECK is no owner check", () => {
  const p = policyFields({ command: "insert", using: null, check: "(NOT (user_id = auth.uid()))" });
  assert.notEqual(p.owner_comparison, true);
  assert.notEqual(p.owner_with_check, true);
  assert.notEqual(p.owner_required, true);
});

test("a negated owner equality beside a positive one leaves the positive one: required, not_read stays visible", () => {
  const p = fields("((user_id = auth.uid()) AND (NOT (editor_id = auth.uid())))");
  assert.equal(p.owner_comparison, true);
  assert.equal(p.owner_required, true);
  assert.equal(p.ownerColumn, null); // a second user relation (the negated one) leaves no single owner column
});

test("an even number of negations reads as the bare equality, not required", () => {
  for (const using of ["(NOT (NOT (user_id = auth.uid())))", "((user_id = auth.uid()) = true)", "((user_id = auth.uid()) <> false)",
    "(NOT ((user_id = auth.uid()) IS NOT TRUE))", // r2: NOT (e IS FALSE) passes on NULL too, moved to OWNER_NULL_KEPT "(NOT ((user_id = auth.uid()) = false))",
    "((user_id = auth.uid()) IS NOT DISTINCT FROM true)", "(NOT ((user_id = auth.uid()) IS DISTINCT FROM true))"]) {
    const p = fields(using);
    assert.equal(p.owner_comparison, true, using);
    assert.equal(p.owner_using, true, using);
    assert.equal(p.owner_required, false, using);
  }
  const t = fields(`(NOT (NOT (tenant_id = ${TENANT})))`);
  assert.equal(t.tenant_comparison, true);
  assert.equal(t.tenant_required, false);
});

const TENANT_NEGATED = [
  `(NOT (tenant_id = ${TENANT}))`,
  `((tenant_id = ${TENANT}) IS FALSE)`,
  `((tenant_id = ${TENANT}) = false)`,
  `((tenant_id = ${TENANT}) IS NOT TRUE)`,
  `(NOT (NOT (NOT (tenant_id = ${TENANT}))))`,
  `(NOT (tenant_id = current_setting('request.jwt.claim.tenant_id'::text, true)))`,
];

for (const using of TENANT_NEGATED) {
  test(`a negated tenant equality is no tenant guard: ${using}`, () => {
    const p = fields(using);
    assert.notEqual(p.tenant_comparison, true);
    assert.notEqual(p.tenant_using, true);
    assert.notEqual(p.tenant_required, true);
    assert.deepEqual(p.tenantColumns, []);
  });
}

test("<> and != stay no comparison; NOT of them stays not_read", () => {
  for (const using of ["(user_id <> auth.uid())", "(user_id != auth.uid())", `(tenant_id <> ${TENANT})`]) {
    const p = fields(using);
    assert.equal(p.owner_comparison, false, using);
    assert.equal(p.tenant_comparison, false, using);
  }
  for (const using of ["(NOT (user_id <> auth.uid()))", "(NOT (user_id != auth.uid()))"]) {
    assert.equal(fields(using).owner_comparison, "not_read", using);
  }
});

test("controls: a plain owner or tenant equality, and one under IS TRUE, still read as guards", () => {
  const o = fields("(user_id = auth.uid())");
  assert.equal(o.owner_comparison, true);
  assert.equal(o.owner_using, true);
  assert.equal(o.owner_required, true);
  assert.equal(o.ownerColumn, "user_id");
  assert.deepEqual(usingBranches("(user_id = auth.uid())", "docs"), ["owner"]);
  const t = fields(`(tenant_id = ${TENANT})`);
  assert.equal(t.tenant_comparison, true);
  assert.equal(t.tenant_required, true);
  assert.deepEqual(t.tenantColumns, ["tenant_id"]);
  const is = fields("((user_id = auth.uid()) IS TRUE)");
  assert.equal(is.owner_comparison, true);
  assert.equal(is.owner_using, true);
  assert.equal(is.owner_required, false);
  const or = fields("((user_id = auth.uid()) OR (owner_id = auth.uid()))");
  assert.equal(or.owner_comparison, true);
  assert.equal(or.owner_required, false);
});

const MEMBER = (filter) => `(EXISTS ( SELECT 1 FROM members m WHERE ((m.org_id = docs.org_id) AND ${filter})))`;

test("an EXISTS membership whose filter negates the caller is not_read, never member_row", () => {
  for (const filter of ["(NOT (m.user_id = auth.uid()))", "(m.user_id <> auth.uid())", "(m.user_id != auth.uid())",
    "(m.user_id IS DISTINCT FROM auth.uid())", "((m.user_id = auth.uid()) IS FALSE)", "((m.user_id = auth.uid()) = false)",
    "((m.user_id = auth.uid()) IS NOT TRUE)"]) {
    assert.deepEqual(usingBranches(MEMBER(filter), "docs"), ["not_read"], filter);
  }
  assert.deepEqual(usingBranches("(EXISTS ( SELECT 1 FROM staff s WHERE (NOT (s.user_id = auth.uid()))))", "docs"), ["not_read"]);
});

test("controls: a plain EXISTS membership stays member_row; IS NULL and IS NOT NULL filters do not count as negation", () => {
  assert.deepEqual(usingBranches(MEMBER("(m.user_id = auth.uid())"), "docs"), ["member_row"]);
  assert.deepEqual(usingBranches(MEMBER("(m.user_id = auth.uid()) AND (m.revoked_at IS NULL)"), "docs"), ["member_row"]);
  assert.deepEqual(usingBranches(MEMBER("(m.user_id = auth.uid()) AND (m.accepted_at IS NOT NULL)"), "docs"), ["member_row"]);
});

test("NOT EXISTS of a membership and IN of a negated membership are no guard", () => {
  for (const using of ["(NOT (EXISTS ( SELECT 1 FROM members m WHERE ((m.org_id = docs.org_id) AND (m.user_id = auth.uid())))))",
    "(org_id IN ( SELECT m.org_id FROM members m WHERE (NOT (m.user_id = auth.uid()))))"]) {
    const p = fields(using);
    assert.notEqual(p.owner_comparison, true, using);
    assert.notEqual(p.tenant_comparison, true, using);
    assert.deepEqual(usingBranches(using, "docs"), ["not_read"], using);
  }
});

/* r2 (P5 T29-P5-C138): negation parity can't see NULL. A guard reads only when the equality's values that make the
 * policy true are exactly {true}; NOT (e IS FALSE) also keeps the NULL rows. */
const E = "(user_id = auth.uid())";
const OWNER_NULL_KEPT = [
  `(NOT (${E} IS FALSE))`,
  `((${E} IS FALSE) IS FALSE)`,
  `(NOT (${E} IS NOT DISTINCT FROM false))`,
  `((${E} IS FALSE) = false)`,
  `((${E} IS FALSE) <> true)`,
  `((${E} IS FALSE) IS NOT TRUE)`,
  `(NOT ((${E} IS FALSE) AND (deleted_at IS NULL)))`,
];

test("r2: an owner equality whose NULL rows also pass reads not_read, not a guard", () => {
  for (const using of OWNER_NULL_KEPT) {
    const p = fields(using);
    assert.equal(p.owner_comparison, "not_read", using);
    assert.equal(p.owner_using, "not_read", using);
    assert.notEqual(p.owner_required, true, using);
  }
});

test("r2: a tenant equality whose NULL rows also pass is no tenant guard", () => {
  const p = fields(`(NOT ((tenant_id = ${TENANT}) IS FALSE))`);
  assert.notEqual(p.tenant_comparison, true);
  assert.notEqual(p.tenant_using, true);
  assert.deepEqual(p.tenantColumns, []);
});

test("r2 controls: tests that pass only the true rows still read as an owner guard", () => {
  for (const using of [`(NOT (${E} IS NOT TRUE))`, `((${E} = false) IS FALSE)`, `(NOT (${E} IS DISTINCT FROM true))`,
    `((${E} IS NOT TRUE) IS FALSE)`, `(NOT (NOT ${E}))`]) {
    const p = fields(using);
    assert.equal(p.owner_comparison, true, using);
    assert.equal(p.owner_using, true, using);
  }
});

test("r2: an EXISTS membership testing the caller's equality IS NULL or IS UNKNOWN is not_read, never member_row", () => {
  for (const filter of ["((m.user_id = auth.uid()) IS NULL)", "((m.user_id = auth.uid()) IS UNKNOWN)"]) {
    assert.deepEqual(usingBranches(MEMBER(filter), "docs"), ["not_read"], filter);
  }
});

/* r3 (P5 T29-P5-C143): a test above the equality that the value map does not know passed {true} through, so an
 * ordering test, ANY or ALL, COALESCE, CASE, a cast or a non-literal boolean read as a guard. An unknown test now
 * reads not_read; only AND, OR, NOT, IS tests and a comparison with a boolean literal are mapped. */
const OWNER_UNKNOWN_TEST = [
  `(${E} = (1 = 0))`,
  `(${E} <> (1 = 1))`,
  `(${E} IS DISTINCT FROM (1 = 1))`,
  `(${E} < true)`,
  `(${E} <= false)`,
  `(${E} >= false)`,
  `(${E} = ANY (ARRAY[false]))`,
  `(${E} = ANY (ARRAY[true, false]))`,
  `(${E} <> ALL (ARRAY[true]))`,
  `COALESCE(${E}, true)`,
  `CASE WHEN ${E} THEN false ELSE true END`,
  `CASE WHEN ${E} THEN true ELSE true END`,
  `((${E})::integer = 0)`,
  `((${E})::text = 'false'::text)`,
  `((${E})::text <> 'true'::text)`,
];

test("r3: an owner equality under a test the value map does not know reads not_read, not a guard", () => {
  for (const using of OWNER_UNKNOWN_TEST) {
    const p = fields(using);
    assert.equal(p.owner_comparison, "not_read", using);
    assert.equal(p.owner_using, "not_read", using);
    assert.notEqual(p.owner_required, true, using);
    assert.notDeepEqual(usingBranches(using, "docs"), ["owner"], using);
  }
});

test("r3: a tenant equality under an unknown test is no tenant guard", () => {
  const T = `(tenant_id = ${TENANT})`;
  for (const using of [`(${T} < true)`, `COALESCE(${T}, true)`, `(${T} = ANY (ARRAY[false]))`]) {
    const p = fields(using);
    assert.notEqual(p.tenant_comparison, true, using);
    assert.notEqual(p.tenant_using, true, using);
    assert.deepEqual(p.tenantColumns, [], using);
  }
});

test("r3 controls: a comparison with a boolean literal that passes only true rows stays an owner guard", () => {
  for (const using of [`(${E} > false)`, `(${E} >= true)`, `(true <= ${E})`, `(${E} IS TRUE)`, `(${E} = true)`]) {
    const p = fields(using);
    assert.equal(p.owner_comparison, true, using);
    assert.equal(p.owner_using, true, using);
  }
});

test("r3: an EXISTS membership testing the caller's equality through an unknown test is not_read, never member_row", () => {
  const M = "(m.user_id = auth.uid())";
  for (const filter of [`(${M} = (1 = 0))`, `(${M} <> (1 = 1))`, `(${M} IS DISTINCT FROM (1 = 1))`, `(${M} < true)`,
    `(${M} <= false)`, `(${M} >= false)`, `(${M} = ANY (ARRAY[false]))`, `(${M} <> ALL (ARRAY[true]))`,
    `COALESCE(${M}, true)`, `CASE WHEN ${M} THEN false ELSE true END`, `((${M})::integer = 0)`,
    `((${M})::text = 'false'::text)`]) {
    assert.deepEqual(usingBranches(MEMBER(filter), "docs"), ["not_read"], filter);
  }
});

test("r3 controls: membership filters with ordering, ANY or a uuid cast that do not test the caller's equality stay member_row", () => {
  for (const extra of ["(m.expires_at > now())", "(m.role = ANY (ARRAY['admin'::text, 'owner'::text]))",
    "(m.org_id = ((auth.jwt() ->> 'org_id'::text))::uuid)"]) {
    assert.deepEqual(usingBranches(MEMBER(`(m.user_id = auth.uid()) AND ${extra}`), "docs"), ["member_row"], extra);
  }
});

test("r3: CASE and COALESCE are mapped only where the values that pass are known", () => {
  const guard = [`COALESCE(${E}, false)`, `CASE WHEN ${E} THEN true ELSE false END`, `CASE WHEN ${E} THEN true END`,
    `CASE WHEN ${E} THEN true ELSE NULL END`, `CASE WHEN (x = 1) THEN ${E} ELSE false END`];
  const notRead = [`COALESCE(${E}, NULL)`, `COALESCE(${E}, false, true)`, `CASE WHEN ${E} THEN NULL ELSE true END`,
    `CASE WHEN ${E} THEN true WHEN (a = 1) THEN true ELSE false END`, `CASE ${E} WHEN true THEN true ELSE false END`,
    `(NOT COALESCE(${E}, false))`, `(NOT CASE WHEN ${E} THEN true ELSE false END)`];
  for (const using of guard) assert.equal(fields(using).owner_using, true, using);
  for (const using of notRead) assert.equal(fields(using).owner_using, "not_read", using);
});

/* r4 (P5 T29-P5-C145): in EXISTS the token scan missed a function around the caller's test, IN after it, and an IN or
 * ANY list holding the caller beside a member column: each passes every member, so each reads not_read. */
const MEMBER_DOC = (filter) => `(EXISTS ( SELECT 1 FROM members m WHERE ((m.doc_id = docs.id) AND ${filter})))`;

test("r4: an EXISTS membership whose caller test sits in a function, before IN, or in a self-including list is not_read", () => {
  for (const filter of ["GREATEST((m.user_id = auth.uid()), true)", "((m.user_id = auth.uid()) IN (true, false))",
    "(m.user_id IN (auth.uid(), m.user_id))", "(m.user_id = ANY (ARRAY[auth.uid(), m.user_id]))",
    "LEAST((m.user_id = auth.uid()), (m.org_id = docs.org_id))", "(m.user_id IN (m.user_id, auth.uid()))",
    "(m.user_id = ANY (ARRAY[m.invited_by, auth.uid()]))"]) {
    assert.deepEqual(usingBranches(MEMBER_DOC(filter), "docs"), ["not_read"], filter);
  }
});

test("r4 controls: a caller in a plain IN or ANY list, or functions with no test inside, stay member_row", () => {
  for (const filter of ["(m.user_id IN (auth.uid()))", "(m.user_id = ANY (ARRAY[auth.uid()]))",
    "(m.user_id = ANY (ARRAY[auth.uid(), '00000000-0000-0000-0000-000000000000'::uuid]))",
    "(m.user_id = auth.uid()) AND (lower(m.role) = 'admin'::text)",
    "(m.user_id = auth.uid()) AND (m.expires_at > now())",
    "(m.user_id = auth.uid()) AND (m.status IN ('active'::text, 'invited'::text))",
    "(m.user_id = auth.uid()) AND (m.org_id IN ( SELECT o.id FROM orgs o WHERE (o.active = true)))"]) {
    assert.deepEqual(usingBranches(MEMBER_DOC(filter), "docs"), ["member_row"], filter);
  }
});

/* CH-C12-4 (P5 T29-P5-C148, T29-P1-C1064 ruling 3): an EXISTS membership that names the caller but compares no member
 * column with it ties nothing to the caller, so any signed-in user passes for every doc with a member: not_read. */
test("CH-C12-4: an EXISTS membership naming the caller with no member column compared to it is not_read", () => {
  for (const filter of ["(auth.uid() IS NOT NULL)", "(m.user_id IS NOT NULL) AND (auth.uid() IS NOT NULL)",
    "(auth.uid() = auth.uid())", "(length((auth.uid())::text) > 0)",
    "(m.user_id = m.user_id) AND (auth.uid() IS NOT NULL)",
    "(array_position(ARRAY[auth.uid(), m.user_id], m.user_id) > 0)", "(docs.owner_id = auth.uid())"]) {
    assert.deepEqual(usingBranches(MEMBER_DOC(filter), "docs"), ["not_read"], filter);
  }
});

test("CH-C12-4 controls: a member column compared with the caller stays member_row", () => {
  for (const filter of ["(m.user_id = auth.uid())", "(auth.uid() = m.user_id)", "(m.user_id = ( SELECT auth.uid() AS uid))",
    "((m.user_id)::text = (auth.uid())::text)", "(m.user_id = ANY (ARRAY[auth.uid(), NULL::uuid]))",
    "(m.user_id IN (auth.uid()))", "(m.user_id = auth.uid()) AND (m.expires_at > now())",
    "(m.user_id = ((auth.jwt() ->> 'sub'::text))::uuid)", "(user_id = auth.uid())"]) {
    assert.deepEqual(usingBranches(MEMBER_DOC(filter), "docs"), ["member_row"], filter);
  }
});

/* CH-C12-5 (P5 T29-P5-C157, T29-P1-C1068): a caller comparison whose result is then tested for NULL is true for every
 * member row with a non-null user_id (IS binds looser than =), so any signed-in user passes for every doc with a
 * member: not_read, in both the doc_id and the org_id EXISTS forms. */
const MEMBER_ORG = (filter) => `(EXISTS ( SELECT 1 FROM members m WHERE ((m.org_id = docs.org_id) AND ${filter})))`;

test("CH-C12-5: an EXISTS membership whose caller comparison is tested for NULL is not_read", () => {
  const nullTested = ["((m.user_id = auth.uid()) IS NOT NULL)", "((auth.uid() = m.user_id) IS NOT NULL)",
    "((m.user_id IN (auth.uid())) IS NOT NULL)"];
  const filters = [...nullTested, ...nullTested.map((f) => `${f} AND (m.user_id IS NOT NULL)`),
    "(m.user_id = auth.uid() IS NOT NULL)"];
  for (const form of [MEMBER_DOC, MEMBER_ORG]) {
    for (const filter of filters) assert.deepEqual(usingBranches(form(filter), "docs"), ["not_read"], form(filter));
  }
});

test("CH-C12-5 controls: IS TRUE, = true and a plain IS NOT NULL beside a real comparison stay member_row", () => {
  const keep = ["((m.user_id = auth.uid()) IS TRUE)", "((m.user_id = auth.uid()) = true)", "(m.user_id = auth.uid())",
    "(m.user_id = ( SELECT auth.uid() AS uid))", "((m.user_id)::text = (auth.uid())::text)",
    "(m.user_id = ANY (ARRAY[auth.uid(), NULL::uuid]))", "(m.user_id IN (auth.uid()))",
    "(m.user_id = auth.uid()) AND (m.expires_at > now())", "(m.user_id = auth.uid()) AND (m.user_id IS NOT NULL)"];
  const notRead = ["((m.user_id = auth.uid()) IS NOT UNKNOWN)", "((m.user_id = auth.uid()) IS NOT FALSE)",
    "((m.user_id = auth.uid()) >= false)", "((m.user_id = auth.uid()) <= true)"];
  for (const form of [MEMBER_DOC, MEMBER_ORG]) {
    for (const filter of keep) assert.deepEqual(usingBranches(form(filter), "docs"), ["member_row"], form(filter));
    for (const filter of notRead) assert.deepEqual(usingBranches(form(filter), "docs"), ["not_read"], form(filter));
  }
});

/* CH-C12-5 low 1 (P5 T29-P5-C168, T29-P1-C1069): an ARRAY[...] around the caller comparison, or a subscript or cast
 * after a group, still ends in a test for NULL, which is true for every member: not_read. The group walk counted only
 * round brackets, so these read member_row. */
test("CH-C12-5 low 1: a caller comparison inside ARRAY[...] or a subscripted group, then tested for NULL, is not_read", () => {
  const filters = ["(ARRAY[(m.user_id = auth.uid())] IS NOT NULL)", "(ARRAY[m.user_id = auth.uid()] IS NOT NULL)",
    "(ARRAY[(m.user_id = auth.uid()), true] IS NOT NULL)", "(ARRAY[ARRAY[(m.user_id = auth.uid())]] IS NOT NULL)",
    "((ARRAY[(m.user_id = auth.uid())])[1] IS NOT NULL)", "((ARRAY[(m.user_id = auth.uid())])[1] IS NULL)",
    "(ARRAY[(m.user_id = auth.uid())]::boolean[] IS NOT NULL)", "(ARRAY[(m.user_id IN (auth.uid()))] NOTNULL)"];
  for (const form of [MEMBER_DOC, MEMBER_ORG]) {
    for (const filter of filters) assert.deepEqual(usingBranches(form(filter), "docs"), ["not_read"], form(filter));
  }
});

test("CH-C12-5 low 1 controls: an array beside or inside a real caller comparison stays member_row", () => {
  const keep = ["(m.user_id = ANY (ARRAY[auth.uid(), NULL::uuid]))", "(m.user_id = (ARRAY[auth.uid()])[1])",
    "((m.user_id = auth.uid()) AND (ARRAY[m.role] IS NOT NULL))", "((m.user_id = auth.uid()) AND (m.tags[1] IS NOT NULL))"];
  for (const form of [MEMBER_DOC, MEMBER_ORG]) {
    for (const filter of keep) assert.deepEqual(usingBranches(form(filter), "docs"), ["member_row"], form(filter));
  }
});
