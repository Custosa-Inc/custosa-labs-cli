/* T29 CF11 (T29-P3-C2174 items 5 to 7): three arguments the CLI dropped or passed without a word are refused here,
 * with a line that names the goal or field that takes them, and nothing is sent:
 * 5. check_schema goal check with finding_ids (only fix takes them; verify was refused already);
 * 6. get_result select.file that core's path refuses (/abs, a .. part, //), in the tool's schema and in the handler;
 * 7. schema_guidance with a field meant for another goal (entities is plan's, stack and need pattern's, practice_id
 *    explain's). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { makeRunCheck, RESULT_TOOL, TOOL_ERRORS } from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { EVALUATE_OK, knownSessions, stub } from "./stub-evaluator.mjs";

const AjvMod = createRequire(import.meta.url)("ajv");
const Ajv = AjvMod.default ?? AjvMod;
const RULES = loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url)));
const RULESET = { id: "2026-10-20.0123abcd", rules: RULES, queries: [] };
const TOKEN = `phisc_${"t".repeat(43)}`;
const SESSION = "ps_abcdefghijklmnopqrstuv";
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const quiet = {
  ruleset: RULESET,
  collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
  collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
};

function repo() {
  const root = temp("cf11-");
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "src/db.ts"), 'export async function save(p) { await db.from("patients").insert(p); }\n');
  return root;
}

async function setup() {
  const configDir = join(temp("cf11-cfg-"), "custosa");
  const s = await stub(() => ({ status: 200, json: EVALUATE_OK }));
  writeToken(TOKEN, { configDir, host: new URL(s.url).origin });
  const runCheck = makeRunCheck({
    sessions: knownSessions(), configDir, localOnly: false, buildOptions: quiet,
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} },
  });
  return { s, runCheck };
}

test("CF11 item 5: goal check with finding_ids is refused and sends nothing; fix still sends them", async () => {
  const root = repo();
  const { s, runCheck } = await setup();
  try {
    const refused = await runCheck({ goal: "check", finding_ids: ["rls-forced@public.patients"] }, { roots: [root] });
    assert.equal(refused.error, "finding_ids_need_fix");
    assert.equal(refused.next_step, TOOL_ERRORS.finding_ids_need_fix);
    assert.match(refused.next_step, /goal fix/);
    assert.equal(s.calls.length, 0, "a refused check sends nothing");
  } finally { await s.close(); }
});

test("CF11 item 6: get_result's file takes core's path only, in the schema and in the handler", async () => {
  const valid = new Ajv({ strict: true }).compile(RESULT_TOOL.inputSchema);
  const call = (file) => ({ goal: "check", session: SESSION, select: { file } });
  for (const bad of ["/etc/passwd", "../x.ts", "src/../x.ts", "src//x.ts", "./x.ts", "src/"]) {
    assert.equal(valid(call(bad)), false, bad);
  }
  for (const good of ["src/db.ts", "supabase/migrations/0001_init.sql", "app/[id]/page.tsx", ".env.example"]) {
    assert.equal(valid(call(good)), true, `${good} ${JSON.stringify(valid.errors)}`);
  }
  const root = repo();
  const { s, runCheck } = await setup();
  try {
    for (const bad of ["/etc/passwd", "../x.ts", "src//x.ts"]) {
      const got = await runCheck(call(bad), { roots: [root] });
      assert.equal(got.error, "result_args_invalid", bad);
      assert.match(got.next_step, /select file is a path inside the project/);
    }
    assert.equal(s.calls.length, 0, "nothing sent");
    await runCheck(call("src/db.ts"), { roots: [root] });
    assert.deepEqual(s.calls[0].body.select, { file: "src/db.ts" });
  } finally { await s.close(); }
});

test("CF11 item 7: a schema_guidance field of another goal is refused with the goal that takes it", async () => {
  const root = repo();
  const { s, runCheck } = await setup();
  try {
    const cases = [
      [{ goal: "explain", practice_id: "rls-enabled", stack: "nextjs-supabase" }, "stack", "pattern"],
      [{ goal: "pattern", stack: "nextjs-supabase", need: "audit-log", practice_id: "rls-enabled" }, "practice_id", "explain"],
      [{ goal: "explain", practice_id: "rls-enabled", entities: [{ name: "patients" }] }, "entities", "plan"],
      [{ goal: "plan", entities: [{ name: "patients" }], need: "audit-log" }, "need", "pattern"],
    ];
    for (const [args, field, takes] of cases) {
      const got = await runCheck({ session: SESSION, ...args }, { roots: [root] });
      assert.equal(got.error, "field_for_other_goal", JSON.stringify(args));
      assert.equal(got.next_step, `${field} goes only with schema_guidance goal ${takes}, not goal ${args.goal}. Drop it, or `
        + `send goal ${takes}, and call schema_guidance again.`);
    }
    assert.equal(s.calls.length, 0, "nothing sent");
    await runCheck({ session: SESSION, goal: "explain", practice_id: "rls-enabled" }, { roots: [root] });
    assert.deepEqual(s.calls[0].body, { goal: "explain", session: SESSION, practice_id: "rls-enabled" });
  } finally { await s.close(); }
});
