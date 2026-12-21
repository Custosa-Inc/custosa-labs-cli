/* T29 A1 CH-C12-3 (P5 check): usingBranches reads pg_catalog.current_setting as a session value like the bare form;
 * member_row needs a real join predicate (outer_table.col = sub.col on the subquery's top-level AND path of its WHERE
 * or of an inner JOIN's ON), not a mention of the outer table anywhere; auth.email() names the caller (one person),
 * auth.role() does not (a role, every signed-in caller has it); callsAny has a step cap like its siblings. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { usingBranches } from "../lib/inspector/policyexpr.mjs";

const b = (text) => usingBranches(text, "docs");

test("pg_catalog.current_setting reads as the bare current_setting does (not none)", () => {
  assert.deepEqual(b("(pg_catalog.current_setting('app.admin'::text) = 'on'::text)"), ["not_read"]);
  for (const [q, bare] of [
    ["(pg_catalog.current_setting('app.admin'::text) = 'on'::text)", "(current_setting('app.admin'::text) = 'on'::text)"],
    ["(pg_catalog.current_setting('app.admin'::text, true) IS NOT NULL)", "(current_setting('app.admin'::text, true) IS NOT NULL)"],
    ["((pg_catalog.current_setting('app.role'::text) = 'admin'::text) AND (docs.public = true))",
      "((current_setting('app.role'::text) = 'admin'::text) AND (docs.public = true))"],
  ]) assert.deepEqual(b(q), b(bare), q);
});

test("an EXISTS that names the outer table but never joins it is not member_row", () => {
  // P5's probe: docs.id only in the select list; any member reads every row
  assert.deepEqual(b("(EXISTS ( SELECT docs.id FROM members m WHERE (m.user_id = auth.uid())))"), ["member"]);
  for (const text of [
    // the tie under an OR: an admin member reads every row
    "(EXISTS ( SELECT 1 FROM members m WHERE ((m.user_id = auth.uid()) AND ((m.doc_id = docs.id) OR (m.admin = true)))))",
    // the tie in a LEFT JOIN's ON keeps every member row
    "(EXISTS ( SELECT 1 FROM (members m LEFT JOIN links l ON ((l.doc_id = docs.id)))) WHERE (m.user_id = auth.uid())))",
    // the tie inside a nested subquery of the select list
    "(EXISTS ( SELECT ( SELECT 1 WHERE (docs.id = m.doc_id)) AS x FROM members m WHERE (m.user_id = auth.uid())))",
    // the outer table compared with itself
    "(EXISTS ( SELECT 1 FROM members m WHERE ((m.user_id = auth.uid()) AND (docs.owner_id = docs.id))))",
    // a second arm of a UNION with no tie
    "(EXISTS ( SELECT 1 FROM members m WHERE ((m.user_id = auth.uid()) AND (m.doc_id = docs.id)) UNION SELECT 1 FROM staff s WHERE (s.user_id = auth.uid())))",
    // an aggregate with no GROUP BY returns one row whatever matched
    "(EXISTS ( SELECT count(*) AS count FROM members m WHERE ((m.user_id = auth.uid()) AND (m.doc_id = docs.id))))",
    // the outer table in a constant test only
    "(EXISTS ( SELECT 1 FROM members m WHERE ((m.user_id = auth.uid()) AND (docs.public = true))))",
  ]) assert.notDeepEqual(b(text), ["member_row"], text);
});

test("a real join predicate still grades member_row", () => {
  for (const text of [
    "(EXISTS ( SELECT 1 FROM members m WHERE ((m.user_id = auth.uid()) AND (m.doc_id = docs.id))))",
    "(EXISTS ( SELECT 1 FROM members m WHERE ((docs.id = m.doc_id) AND (m.user_id = auth.uid()))))",
    "(EXISTS ( SELECT 1 FROM members m WHERE ((m.user_id = auth.uid()) AND (m.doc_id = (docs.id)::text))))",
    "(EXISTS ( SELECT 1 FROM (members m JOIN teams t ON ((t.id = m.team_id) AND (t.id = docs.team_id))) WHERE (m.user_id = auth.uid())))",
    "(EXISTS ( SELECT 1 FROM (members m INNER JOIN teams t ON ((t.id = docs.team_id))) WHERE (m.user_id = auth.uid())))",
  ]) assert.deepEqual(b(text), ["member_row"], text);
});

test("auth.email() names the caller; auth.role() does not", () => {
  assert.deepEqual(b("(EXISTS ( SELECT 1 FROM invites i WHERE ((i.email = auth.email()) AND (i.doc_id = docs.id))))"), ["member_row"]);
  assert.deepEqual(b("(EXISTS ( SELECT 1 FROM staff s WHERE (s.email = auth.email())))"), ["member"]);
  // a role is not a person: never caller-scoped
  for (const text of [
    "(EXISTS ( SELECT 1 FROM grants g WHERE ((g.role = auth.role()) AND (g.doc_id = docs.id))))",
    "(EXISTS ( SELECT 1 FROM grants g WHERE ((g.role = auth.role()))))",
  ]) {
    const got = b(text);
    assert.ok(!got.includes("member_row") && !got.includes("member") && !got.includes("owner"), `${text} -> ${got}`);
  }
  assert.deepEqual(b("(auth.role() = 'authenticated'::text)"), ["signed_in"]);
});

test("callsAny has a step cap like namesCaller and callsUnread", () => {
  const src = readFileSync(new URL("../lib/inspector/policyexpr.mjs", import.meta.url), "utf8");
  const body = src.slice(src.indexOf("function callsAny("), src.indexOf("\n}\n", src.indexOf("function callsAny(")));
  assert.match(body, /\+\+steps > MAX_TOKENS \* 4\) throw new ParseError/);
});
