/* T29 A1 CH-C09-1: core offers a handler record's place (the CLI's own 64-hex handler HMAC) and its record and finding
 * ids (practice@<64 hex>) as refs (findings_db ref_help: rec place and finding_ids; api _bind_refs binds finding object
 * ids). The pre-send screen refused every one of them as a secret in refs (verdicts, concerns, answers) and in a row's
 * object, so the refs core asks for could never be sent. Exactly those shapes pass; a secret-shaped value still never
 * leaves. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { ANSWER_NAME, concernsProblem, findingsProblem, rowsForSend, verdictsProblem } from "../lib/inspector/tool.mjs";

const hexes = Array.from({ length: 200 }, () => randomBytes(32).toString("hex"));
const VERDICT = { practice_id: "authz-every-handler", outcome: "pass" };
const CONCERN = { practice_id: "authz-every-handler", note: "A route skips the session check." };
const ISSUED = (h) => [h, `authz-every-handler@${h}`];
// secret-shaped near misses: a token prefix, 65 hex, an upper-case hex run, a second @ in the practice part
const STILL_SECRET = (h) => ["sntryu" + "_" + h, `${h}0`, h.toUpperCase(), `authz@x@${h}`];

test("CH-C09-1: an issued handler place or handler finding id passes every ref screen", () => {
  for (const h of hexes) {
    for (const ref of ISSUED(h)) {
      assert.equal(verdictsProblem({ verdicts: [{ ...VERDICT, refs: [ref] }] }), null, ref);
      assert.equal(concernsProblem({ concerns: [{ ...CONCERN, refs: [ref] }] }), null, ref);
      assert.equal(findingsProblem(ANSWER_NAME, { session: "s1", answers: [{ id: `authz-every-handler@${h}`, outcome: "ok", refs: [ref] }] }), null, ref);
    }
    const out = rowsForSend([{ practice_id: "authz-every-handler", object: `authz-every-handler@${h}`, outcome: "ok" }]);
    assert.deepEqual(out.refused, [], h);
  }
});

test("CH-C09-1: a secret-shaped value near those shapes is still refused in every ref site", () => {
  for (const h of hexes.slice(0, 20)) {
    for (const ref of STILL_SECRET(h)) {
      assert.match(verdictsProblem({ verdicts: [{ ...VERDICT, refs: [ref] }] }) ?? "", /refs\[0\] holds/, ref);
      assert.match(concernsProblem({ concerns: [{ ...CONCERN, refs: [ref] }] }) ?? "", /refs\[0\] holds/, ref);
      assert.match(findingsProblem(ANSWER_NAME, { session: "s1", answers: [{ id: "authz-every-handler@public.x", outcome: "ok", refs: [ref] }] }) ?? "",
        /refs\[0\] holds/, ref);
    }
    const row = rowsForSend([{ practice_id: "authz-every-handler", object: "sntryu" + "_" + h, outcome: "ok" }]);
    assert.equal(row.rows.length, 0, h);
  }
});
