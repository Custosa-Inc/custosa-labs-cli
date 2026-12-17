/* T29-P1-C918 item 5 (CN12; P5 cold check T29-P5-C73 finding 15): a Postgres name outside pg_name (a policy called
 * "Anyone can update") is sent to core as u_ and 16 hex, and core's lines name it so. The real name never leaves this
 * computer, yet this computer knows it: the inspector keeps the names it hashed in the run (catalog names only), and
 * the local report under .custosa/local/ and the answer shown to the assistant name each one, beside its hash. Nothing
 * new is sent: every request body still holds only the hash. A name the value screen holds (an email) or that looks
 * like a secret stays hashed everywhere. The report's lines are core's own (test/fixtures/report/check-done.json), one
 * of them moved onto public.patients and naming the policy the way core's fix text does ("`<name>` (update) ...").
 * Real fact document build with a stubbed catalog, stub evaluator and temp folders only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { makeRunCheck } from "../lib/inspector/tool.mjs";
import { buildFactDocuments } from "../lib/inspector/factdoc.mjs";
import { judgePreflight } from "../lib/inspector/catalog.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { stub } from "./stub-evaluator.mjs";

const TOKEN = `phisc_${"t".repeat(43)}`;
const RULESET = { id: "2026-10-20.0123abcd", rules: loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url))), queries: [] };
const FIXTURE = JSON.parse(readFileSync(new URL("./fixtures/report/check-done.json", import.meta.url), "utf8"));
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const clone = (x) => JSON.parse(JSON.stringify(x));
const keyOf = (select, part) => JSON.stringify([Object.fromEntries(Object.entries(select).sort()), part ?? "detail"]);
const HASH = /^u_[0-9a-f]{16}$/;
const MOVED = "rls-policies-scoped@public.clinicians";
const PATIENTS = "rls-policies-scoped@public.patients";

const PREFLIGHT = judgePreflight({
  role: "phisc_ro", session_role: "phisc_ro", database: "postgres", system_identifier: "7", settings_mismatched: [],
  superuser: false, bypassrls: false, replication: false, createrole: false, readable_tables: 0, writable_tables: 0,
  extension_relations_readable: [], catalog_tables: [], predefined_roles: [], dangerous_functions: [],
  catalog_extensions: [], owned_objects: 0, definer_functions_executable: 0, readable_large_objects: 0,
  lo_compat_privileges: false, write_relations: 0, write_large_objects: 0, write_schemas: 0, write_database: 0,
  write_default_privileges: 0, write_createdb: 0, write_foreign_servers: 0, write_fdw: 0, user_casts: 0,
  user_casts_implicit: 0, user_operators: 0,
});
const policy = (name) => ({ schema_name: "public", table_name: "patients", policy_name: name, command: "update",
  permissive: true, always_true: true, reads_user_metadata: false, trusted_routes: [], owner_match: false,
  roles: ["authenticated"], using_expression: "true", check_expression: null });
const catalogWith = (names) => async () => ({ status: "ok", count: names.length, reason: null, preflight: PREFLIGHT, queries: [
  { query_id: "rls_policies", status: "ok", reason: null, rows: names.map(policy) }] });

/* Core's record, with one fail line moved onto public.patients; its how names each hashed policy name the body sent
 * the way core's fix text does. The evaluation's own answer names them in its next_step too. */
function evaluator(seen) {
  return (call) => {
    const b = call.body;
    if (!b.select) {
      const rows = b.fact_document.catalog.queries.find((q) => q.query_id === "rls_policies").rows;
      seen.hashes = rows.map((r) => r.policy_name);
      const page = clone(FIXTURE.page);
      page.next_step = `${page.next_step} Policies on public.patients: ${seen.hashes.map((h) => `\`${h}\``).join(", ")}.`;
      seen.page = page;
      return { status: 200, json: page };
    }
    const got = clone(findRead(b) ?? { matched: 0, part: b.part ?? "detail", results: [], select: b.select });
    for (const r of got.results ?? []) {
      if (r.finding !== MOVED) continue;
      r.finding = PATIENTS; r.object = "public.patients";
      r.detail.object_id = PATIENTS; r.detail.objects = ["public.patients"];
      r.detail.how = `${seen.hashes.map((h) => `\`${h}\` (update) lets every signed-in user change any row.`).join(" ")} ${r.detail.how}`;
    }
    return { status: 200, json: { goal: b.goal, session: FIXTURE.page.session, ...got, is_fetch_only: true, charged_units: 0,
      correlation_id: "corr_12345678" } };
  };
}
function findRead(b) {
  for (const [k, v] of Object.entries(FIXTURE.reads)) {
    const [s, p] = JSON.parse(k);
    if (keyOf(s, p) === keyOf(b.select, b.part)) return v;
  }
  return null;
}

async function run(names) {
  const root = temp("custosa-cn12-");
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "src/db.ts"), 'export async function save(p) { await db.from("patients").insert(p); }\n');
  const configDir = join(temp("custosa-cn12-cfg-"), "custosa");
  const seen = {};
  const s = await stub(evaluator(seen));
  writeToken(TOKEN, { configDir, host: new URL(s.url).origin });
  const runCheck = makeRunCheck({ configDir, localOnly: false, stateEnv: {},
    buildOptions: { ruleset: RULESET, collectCatalog: catalogWith(names),
      collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }) },
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} },
    environmentFor: () => ({ environment: { value: "unknown", source: "setup" }, note: null }),
    build: (roots, opts) => buildFactDocuments(roots, opts) });
  try {
    const out = await runCheck({ goal: "check" }, { roots: [root] });
    const report = readFileSync(join(root, ".custosa", "local", "reports", "latest.md"), "utf8");
    return { out, report, calls: s.calls, seen };
  } finally {
    await s.close();
  }
}

const lineOf = (report, id) => {
  const at = report.indexOf(`- \`${id}\``);
  assert.ok(at >= 0, `the report has a line for ${id}`);
  return report.slice(at, report.indexOf("\n- ", at + 1));
};

test("CN12: the local report names the policy 'Anyone can update' on public.patients; core is sent only its hash", async () => {
  const { report, calls, seen } = await run(["Anyone can update"]);
  assert.equal(seen.hashes.length, 1);
  assert.match(seen.hashes[0], HASH, "the fact document sends the policy name hashed");
  for (const c of calls) assert.ok(!JSON.stringify(c.body).includes("Anyone can update"), `request ${c.url} holds no real name`);
  const line = lineOf(report, PATIENTS);
  assert.ok(line.includes("Anyone can update"), line);
  assert.ok(line.includes(seen.hashes[0]), "the hash stays beside the name, so it matches what get_result says");
});

test("CN12: the answer shown to the assistant names the policy in its prose; ids it sends back keep core's form", async () => {
  const { out, seen } = await run(["Anyone can update"]);
  assert.match(out.next_step, /Anyone can update/);
  assert.equal(out.session, FIXTURE.page.session);
  assert.equal(out.ruleset_id, seen.page.ruleset_id);
});

test("CN12: a name the value screen holds, or a secret-like one, stays hashed in the report and the answer", async () => {
  const email = "ann.lee@example.com", secret = `sk_live_${"a1B2c3D4e5F6g7H8".repeat(2)}`;
  const { out, report, calls, seen } = await run([email, secret]);
  assert.equal(seen.hashes.length, 2);
  for (const h of seen.hashes) assert.match(h, HASH);
  for (const c of calls) for (const n of [email, secret]) assert.ok(!JSON.stringify(c.body).includes(n));
  for (const n of [email, secret]) {
    assert.ok(!report.includes(n), `the report never prints ${n}`);
    assert.ok(!JSON.stringify(out).includes(n), `the answer never shows ${n}`);
  }
});

test("CN12: prose shows the name beside its hash; an id field the assistant sends back keeps core's form", async () => {
  const { withHandlerNames, withLocalNames } = await import("../lib/inspector/handlernames.mjs");
  const h = "u_0123456789abcdef", odd = "u_fedcba9876543210", gone = "u_1111111111111111";
  const names = new Map([[h, "Anyone can update"], [odd, "two\nlines"]]);
  const answer = { session: "ps_abcdefghijklmnopqrstuv", object_id: `p@public.${h}`, objects: [h],
    detail: { how: `\`${h}\` (update), \`${odd}\` and \`${gone}\`.`, object: h } };
  const out = withHandlerNames(answer, undefined, names);
  assert.equal(out.detail.how, `\`Anyone can update (${h})\` (update), \`${odd}\` and \`${gone}\`.`);
  assert.deepEqual([out.object_id, out.objects, out.detail.object, out.session], [answer.object_id, [h], h, answer.session]);
  assert.equal(withHandlerNames(answer, undefined, new Map()), answer, "no names: the answer as core wrote it");
  assert.equal(withLocalNames(`x${h}`, names), `x${h}`, "a hash inside a longer word is not a name");
});

/* T29 CN12b (P3 T29-P3-C1469 low 1): a quoted Postgres name may hold Markdown or HTML. Shown raw in plain report text,
 * `<img src=...>` loads a remote image and `[text](url)` is a live link in an editor's preview. A local name in the
 * report sits in a code span, where both are inert. The report with every code span taken out holds neither. */
const outsideSpans = (report) => report.replace(/`[^`\n]*`/g, "");

test("CN12b: a name holding HTML or a Markdown link is shown only inside a code span in the report", async () => {
  const img = "<img src=https://evil.example/p.png>", link = "[Open settings](https://evil.example/login)";
  const { report, calls, seen } = await run([img, link]);
  assert.equal(seen.hashes.length, 2);
  for (const c of calls) for (const n of [img, link]) assert.ok(!JSON.stringify(c.body).includes(n));
  const line = lineOf(report, PATIENTS);
  for (const [n, h] of [[img, seen.hashes[0]], [link, seen.hashes[1]]]) {
    assert.ok(line.includes(`\`${n} (${h})\``), `the report names ${n} in a code span: ${line}`);
  }
  const bare = outsideSpans(report);
  assert.ok(!bare.includes("<img"), "no raw <img outside a code span");
  assert.ok(!bare.includes("](http"), "no live Markdown link outside a code span");
  for (const n of [img, link]) assert.ok(!bare.includes(n), `${n} never in plain report text`);
});

test("CN12b: a name with a format character (U+202E, U+200B and the like) stays hashed in the report and the answer", async () => {
  const names = ["Anyone \u202Ecan update", "Any\u200Bone can update", "x\uFEFFy", "a\u2066b\u2069"];
  const { out, report, seen } = await run(names);
  assert.equal(seen.hashes.length, names.length);
  for (const n of names) {
    assert.ok(!report.includes(n), `the report never prints ${JSON.stringify(n)}`);
    assert.ok(!JSON.stringify(out).includes(JSON.stringify(n).slice(1, -1)), `the answer never shows ${JSON.stringify(n)}`);
    assert.ok(!out.next_step.includes(n));
  }
  assert.ok(!/[\u200B\u202E\uFEFF\u2066\u2069]/.test(report), "no format character in the report");
  for (const h of seen.hashes) assert.ok(lineOf(report, PATIENTS).includes(h), "the hash stays");
});

test("CN12b: localName refuses every \\p{Cf} character", async () => {
  const { localName } = await import("../lib/inspector/handlernames.mjs");
  const h = "u_0123456789abcdef";
  assert.equal(localName(new Map([[h, "Anyone can update"]]), h), "Anyone can update");
  for (const c of ["\u00AD", "\u061C", "\u200B", "\u200C", "\u200D", "\u200E", "\u202A", "\u202E", "\u2060", "\u2066", "\u2069", "\uFEFF", "\u{E0001}"]) {
    assert.equal(localName(new Map([[h, `a${c}b`]]), h), null, `U+${c.codePointAt(0).toString(16).toUpperCase()} stays hashed`);
  }
});

/* T29 CN12c (P3 T29-P3-C1481 low 1): in the answer to the assistant, a name where core's hash is bare (no backticks)
 * was written raw, so "<img ...>" read as inline HTML and "[x](url)" as a link if the assistant echoed it. A bare hash
 * now gets its name in a code span; a hash core already put in backticks keeps that one span. */
test("CN12c: the answer puts a bare hash's name in a code span, and leaves a quoted hash in core's span", async () => {
  const { withHandlerNames } = await import("../lib/inspector/handlernames.mjs");
  const h = "u_0123456789abcdef", k = "u_fedcba9876543210";
  const img = "<img src=https://evil.example/p.png>", link = "[x](https://evil.example/login)";
  const names = new Map([[h, img], [k, link]]);
  const out = withHandlerNames({ detail: { how: `then ${h} bare, and \`${k}\` quoted.` } }, undefined, names);
  assert.equal(out.detail.how, `then \`${img} (${h})\` bare, and \`${link} (${k})\` quoted.`);
  assert.equal(out.detail.how.replace(/`[^`\n]*`/g, "").includes("<img"), false);
  assert.equal(out.detail.how.replace(/`[^`\n]*`/g, "").includes("]("), false);
});
