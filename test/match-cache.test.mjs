/* The rule matches a server keeps between its checks (rules.mjs MatchCache). A second check in the
 * same process runs the rules only on files it has no complete result for; the result is the same, byte for byte, as a
 * run without the cache. Work is counted by the files handed to a rule worker, never by time. Made-up names only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, renameSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import * as engine from "../lib/inspector/rules.mjs";
import { buildFactDocuments } from "../lib/inspector/factdoc.mjs";

const { MatchWorker, WarmPool, loadRules, runRules } = engine;
const KEY = Buffer.from("0123456789abcdef0123456789abcdef");
const RULES = loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url)));
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
function repo(files) {
  const root = temp("match-cache-");
  for (const [p, t] of Object.entries(files)) { mkdirSync(join(root, p, ".."), { recursive: true }); writeFileSync(join(root, p), t); }
  return root;
}
const listed = (...paths) => paths.map((path) => ({ path }));

const CLIENT = `function show(record) {\n  console.log(record.patient);\n  localStorage.setItem("p", record.patient);\n}\n`;
const ROUTE = `export async function GET(request) {\n  return Response.json(await load(request));\n}\nexport async function POST(request) {\n  const user = await requireUser(request);\n  await db.from("audit_log").insert({ user });\n  return Response.json({});\n}\n`;
const APP = { "src/a.js": CLIENT, "src/b.js": "export const b = 1;\n", "app/api/x/route.ts": ROUTE };
const FILES = listed(...Object.keys(APP));
const OPTS = { key: KEY, frameworks: ["nextjs"], workers: 2 };

/* Runs body(run, pool) with one server's pool. run(files, opts, rules) -> {res, ran}: ran is the sorted paths handed to a
 * rule worker. Every run is also compared, as text, with a run that has no pool. fake(job, real) may stand in for a
 * worker's run. */
async function serving(body, { cache } = {}) {
  const pool = cache ? new WarmPool({ cache }) : new WarmPool();
  const real = MatchWorker.prototype.run;
  let ran = null, fake = null;
  MatchWorker.prototype.run = function (job, ...rest) {
    if (ran === null) return real.call(this, job, ...rest);
    ran.push(job.path);
    return fake ? fake(job, () => real.call(this, job, ...rest)) : real.call(this, job, ...rest);
  };
  const run = async (files, opts = {}, rules = RULES, { compare = true } = {}) => {
    ran = [];
    const res = await runRules(rules, files, { ...OPTS, ...opts, warm: pool });
    const seen = ran.sort();
    ran = null;
    if (compare) assert.equal(JSON.stringify(res), JSON.stringify(await runRules(rules, files, { ...OPTS, ...opts })), "the same as an uncached run");
    return { res, ran: seen };
  };
  try { await body(run, pool, (f) => { fake = f; }); } finally { MatchWorker.prototype.run = real; await pool.drop(); }
}

test("a second check with nothing changed runs no rule and gives the same result", () => serving(async (run) => {
  const root = repo(APP);
  const first = await run(FILES, { root });
  assert.deepEqual(first.ran, FILES.map((f) => f.path).sort());
  assert.ok(first.res.matches.length >= 4);
  assert.deepEqual((await run(FILES, { root })).ran, []);
}));

test("the fact document of a second check is the same, byte for byte", async () => {
  const root = repo({ ...APP, "package.json": JSON.stringify({ dependencies: { next: "14.2.0" } }) });
  const configDir = temp("match-cache-cfg-");
  const runs = [];
  await serving(async (run, pool) => {
    const build = async (warm) => {
      const out = await buildFactDocuments([root], { configDir, ruleset: { id: "2026-10-20.0123abcd", rules: RULES, queries: [] }, timeBudgetMs: 300_000,
        collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
        collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }), ...(warm ? { warm } : {}),
        runRules: (rules, files, opts) => {
          const jobs = [];
          const real = MatchWorker.prototype.run;
          MatchWorker.prototype.run = function (job, ...rest) { jobs.push(job.path); return real.call(this, job, ...rest); };
          return runRules(rules, files, opts).finally(() => { MatchWorker.prototype.run = real; runs.push(jobs.length); });
        } });
      assert.equal(out.documents[0].problem, null);
      return JSON.stringify(out.documents[0].document);
    };
    const plain = await build(null), first = await build(pool), second = await build(pool);
    assert.equal(first, plain);
    assert.equal(second, plain);
  });
  assert.ok(runs[1] >= 3);
  assert.deepEqual(runs, [runs[1], runs[1], 0]);
});

test("one changed file is the only one run again, even with the same size and time", () => serving(async (run) => {
  const root = repo(APP);
  await run(FILES, { root });
  const at = statSync(join(root, "src/a.js"));
  writeFileSync(join(root, "src/a.js"), CLIENT.replace("console.log(record.patient)", "console.log(record.visitor)"));
  utimesSync(join(root, "src/a.js"), at.atime, at.mtime);
  assert.equal(statSync(join(root, "src/a.js")).size, at.size);
  const after = await run(FILES, { root });
  assert.deepEqual(after.ran, ["src/a.js"]);
  assert.ok(!after.res.matches.some((m) => m.rule_id.endsWith("console-phi")));
}));

test("a moved file is run at its new path, and the file it replaced is not mistaken for it", () => serving(async (run) => {
  const root = repo(APP);
  await run(FILES, { root });
  renameSync(join(root, "src/a.js"), join(root, "src/c.js"));
  const files = listed("src/c.js", "src/b.js", "app/api/x/route.ts");
  const moved = await run(files, { root });
  assert.deepEqual(moved.ran, ["src/c.js"]);
  assert.ok(moved.res.matches.some((m) => m.path === "src/c.js") && !moved.res.matches.some((m) => m.path === "src/a.js"));
  // two files that trade contents: each result follows the content, at the path it is at now
  writeFileSync(join(root, "src/c.js"), APP["src/b.js"]);
  writeFileSync(join(root, "src/b.js"), CLIENT);
  const traded = await run(files, { root });
  assert.deepEqual(traded.ran, ["src/b.js", "src/c.js"]);
  assert.ok(traded.res.matches.some((m) => m.path === "src/b.js") && !traded.res.matches.some((m) => m.path === "src/c.js"));
}));

test("two projects in one process never get each other's matches", () => serving(async (run) => {
  const one = repo(APP), two = repo({ ...APP, "src/a.js": "export const a = 1;\n" });
  await run(FILES, { root: one, contentKey: "a".repeat(64) });
  // the same path with other content, and the same content under another project's content key
  const other = await run(FILES, { root: two, contentKey: "b".repeat(64) });
  assert.deepEqual(other.ran, FILES.map((f) => f.path).sort());
  assert.ok(!other.res.matches.some((m) => m.path === "src/a.js"));
  assert.deepEqual((await run(FILES, { root: one, contentKey: "a".repeat(64) })).ran, []);
  assert.deepEqual((await run(FILES, { root: two, contentKey: "b".repeat(64) })).ran, []);
}));

test("another install key, local path, language or engine form runs the file again", () => serving(async (run) => {
  const text = CLIENT, file = { path: "src/a.js", text }, opts = { contentKey: "a".repeat(64) };
  const again = async (f, o = {}) => (await run([f], { ...opts, ...o })).ran.length;
  assert.equal(await again(file), 1);
  assert.equal(await again(file), 0);
  assert.equal(await again(file, { key: Buffer.alloc(32, 5) }), 1, "another install key");
  assert.equal(await again({ ...file, local: "src/other.js" }), 1, "another local path");
  assert.equal(await again({ path: "src/sent.js", local: "src/a.js", text }), 1, "another sent path for the same local file");
  assert.equal(await again(file, { factor: false }), 1, "rules run as written, not factored");
  // one rule id given for two languages: only the language tells the two results apart
  const one = RULES.find((r) => r.id.endsWith("console-phi"));
  const both = [one, { ...one, language: "typescript" }];
  assert.equal((await run([{ ...file, lang: "javascript" }], opts, both)).ran.length, 1);
  assert.equal((await run([{ ...file, lang: "typescript" }], opts, both)).ran.length, 1, "another language");
}));

test("other detected frameworks run the files whose rules they change", () => serving(async (run) => {
  const root = repo(APP);
  await run(FILES, { root, frameworks: [] });
  const next = await run(FILES, { root, frameworks: ["nextjs"] });
  assert.deepEqual(next.ran, ["app/api/x/route.ts"]);
  assert.ok(next.res.matches.some((m) => m.kind === "item"));
  assert.deepEqual((await run(FILES, { root, frameworks: ["nextjs"] })).ran, []);
}));

test("a changed rule set runs every file again, also when the rule ids stay the same", () => serving(async (run) => {
  const root = repo(APP);
  await run(FILES, { root });
  const synced = RULES.map((r) => (r.id.endsWith("console-phi") ? { ...r, rule: { pattern: "localStorage.setItem($$$A)" } } : r));
  const after = await run(FILES, { root }, synced);
  assert.deepEqual(after.ran, FILES.map((f) => f.path).sort());
  assert.deepEqual(after.res.matches.filter((m) => m.rule_id.endsWith("console-phi")).map((m) => m.line_start), [3]);
}));

test("a file that was not read in full is run again: past its limit, crashed, a failed rule, a parse error", async () => {
  const clean = { type: "done", parseError: false, recovered: false, late: false, ruleError: false };
  const cut = [
    { killed: true, done: null, crashed: false }, { crashed: true, done: null, killed: false },
    ...[{ late: true }, { ruleError: true }, { parseError: true }, { recovered: true }].map((x) => ({ killed: false, crashed: false, done: { ...clean, ...x } })),
  ];
  for (const outcome of cut) {
    await serving(async (run, pool, stand) => {
      const file = [{ path: "src/a.js", text: CLIENT }];
      stand(async (job, real) => ({ ...outcome, found: (await real()).found }));
      const first = await run(file, {}, RULES, { compare: false });
      assert.equal(first.res.notAnalyzed.length, 1, JSON.stringify(outcome));
      stand(null);
      const second = await run(file);
      assert.deepEqual(second.ran, ["src/a.js"], JSON.stringify(outcome));
      assert.deepEqual(second.res.notAnalyzed, []);
      assert.deepEqual((await run(file)).ran, []);
    });
  }
  await serving(async (run) => { // a real one: the parser had to recover
    const broken = [{ path: "src/a.js", text: `${CLIENT}function (\n` }];
    assert.deepEqual((await run(broken)).res.notAnalyzed, [{ path: "src/a.js", reason: "parse_error" }]);
    assert.deepEqual((await run(broken)).ran, ["src/a.js"]);
  });
});

test("a cancelled check keeps nothing of the file it cut", () => serving(async (run, pool, stand) => {
  const root = repo(APP);
  const stop = new AbortController();
  stand((job, real) => { if (job.path === "src/a.js") stop.abort(); return real(); });
  await run(FILES, { root, workers: 1, signal: stop.signal }, RULES, { compare: false });
  stand(null);
  const after = await run(FILES, { root });
  assert.ok(after.ran.includes("src/a.js"));
  assert.deepEqual(after.res.notAnalyzed, []);
}));

test("the size limit of this check is applied before a kept result", () => serving(async (run) => {
  const file = [{ path: "src/a.js", text: CLIENT }];
  await run(file);
  assert.deepEqual((await run(file, { maxBytes: 10 })).res.notAnalyzed, [{ path: "src/a.js", reason: "too_large" }]);
}));

test("changing a returned match does not reach the kept result", () => serving(async (run) => {
  const file = [{ path: "app/api/x/route.ts", text: ROUTE }];
  const spoil = (res) => { for (const m of res.matches) { m.has_control = true; m.path = "spoiled.ts"; m.rule_id = "spoiled"; } };
  const first = await run(file);
  assert.ok(first.res.matches.some((m) => m.has_control === false));
  spoil(first.res);
  const second = await run(file); // compared with an uncached run
  assert.deepEqual(second.ran, []);
  spoil(second.res);
  assert.deepEqual((await run(file)).ran, []);
}));

test("a helper that changes is read again for the route that calls it, though the route is not run again", () => serving(async (run) => {
  const items = RULES.find((r) => r.id === "auth-on-by-default.typescript-nextjs.route-handler");
  const rules = [{ ...items, control: { has: { stopBy: "end", pattern: "auth()" } } },
    { ...items, id: "auth-on-by-default.typescript-nextjs.auth-unobserved-import", kind: "evidence", control: undefined, follow_import: true,
      rule: { kind: "call_expression", all: [{ has: { field: "function", kind: "identifier" } }, { inside: { stopBy: "end", kind: "function_declaration" } }] } }];
  const route = 'import { guard } from "../../../lib/guard";\nexport async function GET(req) {\n  await guard(req);\n  return 1;\n}\n';
  const open = "export async function guard(req) {\n  return req;\n}\n", shut = "export async function guard(req) {\n  return auth();\n}\n";
  const root = repo({ "app/api/x/route.ts": route, "lib/guard.ts": shut });
  const files = listed("app/api/x/route.ts", "lib/guard.ts");
  const control = (r) => r.res.matches.filter((m) => m.kind === "item").map((m) => m.has_control);
  assert.deepEqual(control(await run(files, { root }, rules)), [true]);
  writeFileSync(join(root, "lib/guard.ts"), open);
  const after = await run(files, { root }, rules);
  assert.deepEqual(after.ran, ["lib/guard.ts"]);
  assert.deepEqual(control(after), [false], "the route no longer has the control its helper lost");
  writeFileSync(join(root, "lib/guard.ts"), shut);
  assert.deepEqual(control(await run(files, { root }, rules)), [true]);
}));

test("the kept results stay under their bound, the longest unused go first, and the result stays the same", async () => {
  assert.equal(typeof engine.MatchCache, "function");
  const files = ["a", "b", "c"].map((n) => ({ path: `src/${n}.js`, text: CLIENT }));
  const one = new engine.MatchCache();
  await serving(async (run) => { await run(files.slice(0, 1)); }, { cache: one });
  assert.ok(one.bytes > 0);
  const cache = new engine.MatchCache({ maxBytes: one.bytes * 2 }); // room for two of them
  await serving(async (run) => {
    await run(files.slice(0, 2), { workers: 1 });
    assert.equal(cache.bytes, one.bytes * 2);
    assert.deepEqual((await run(files.slice(0, 1))).ran, []); // a is used, so b is now the longest unused
    assert.deepEqual((await run(files.slice(2))).ran, ["src/c.js"]);
    assert.ok(cache.bytes <= cache.maxBytes, `${cache.bytes} of ${cache.maxBytes}`);
    assert.deepEqual((await run(files.slice(0, 1))).ran, []);
    assert.deepEqual((await run(files.slice(1, 2))).ran, ["src/b.js"]);
  }, { cache });
  const none = new engine.MatchCache({ maxBytes: 10 }); // one result is past the bound: nothing is kept
  await serving(async (run) => {
    await run(files);
    assert.equal(none.bytes, 0);
    assert.equal((await run(files)).ran.length, 3);
  }, { cache: none });
});

const failing = (code) => async () => { throw Object.assign(new Error(code), { code }); };

test("a kept file met after the workers got stuck is still answered, and one that is not kept is time_limit", async () => {
  for (const code of ["POOL_STUCK", "THREADS_BUSY"]) {
    await serving(async (run, pool, stand) => {
      const kept = { path: "src/a.js", text: CLIENT };
      const alone = await run([kept]);
      stand(failing(code));
      const files = [{ path: "src/new.js", text: "export const n = 1;\n" }, kept, { path: "src/newer.js", text: "export const n = 2;\n" }];
      const { res, ran } = await run(files, { workers: 1 }, RULES, { compare: false });
      assert.deepEqual(ran, ["src/new.js"]);
      assert.deepEqual(res.notAnalyzed, [{ path: "src/new.js", reason: "time_limit" }, { path: "src/newer.js", reason: "time_limit" }], code);
      assert.deepEqual(res.matches, alone.res.matches);
      assert.deepEqual([res.status, res.reason], ["truncated", "timeout"]);
    });
  }
});

test("a check out of time or cancelled is cut before a kept result is looked up", () => serving(async (run) => {
  const file = [{ path: "src/a.js", text: CLIENT }];
  await run(file);
  for (const opts of [{ deadline: Date.now() - 1 }, { signal: AbortSignal.abort() }]) {
    const { res } = await run(file, opts, RULES, { compare: false });
    assert.deepEqual([res.notAnalyzed, res.status], [[{ path: "src/a.js", reason: "time_limit" }], "truncated"]);
  }
}));

test("a check that ran out of time starting its workers says so, also when other files were kept", () => serving(async (run, pool, stand) => {
  const kept = { path: "src/a.js", text: CLIENT };
  await run([kept]);
  stand(failing("SETUP_DEADLINE"));
  const { res } = await run([kept, { path: "src/new.js", text: "export const n = 1;\n" }], { workers: 1 }, RULES, { compare: false });
  assert.deepEqual(res.notAnalyzed, [{ path: "src/new.js", reason: "time_limit" }]);
  assert.equal(res.setupTimedOut, true);
}));

test("with the code rules skipped, a second check reuses the config rules' results", async () => {
  const one = RULES.find((r) => r.id.endsWith("console-phi"));
  const rules = [...RULES, { ...one, id: "phi-in-logs.json-generic.any-pair", language: "json", frameworks: ["generic"], rule: { kind: "pair" } }];
  const root = repo({ "package.json": "{}\n", "src/a.js": CLIENT });
  const configDir = temp("match-cache-cfg-"), lists = [], jobs = [];
  await serving(async (run, pool) => {
    const real = MatchWorker.prototype.run;
    MatchWorker.prototype.run = function (job, ...rest) { jobs.push(job.path); return real.call(this, job, ...rest); };
    try {
      for (let i = 0; i < 2; i++) {
        const out = await buildFactDocuments([root], { configDir, ruleset: { id: "2026-10-20.0123abcd", rules, queries: [] }, timeBudgetMs: 300_000, skipCodeRules: true, warm: pool,
          collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
          collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
          runRules: (list, ...rest) => { lists.push(list.map((r) => r.language)); return runRules(list, ...rest); } });
        assert.equal(out.documents[0].problem, null);
      }
    } finally { MatchWorker.prototype.run = real; }
  });
  assert.deepEqual(lists, [["json"], ["json"]]);
  assert.deepEqual(jobs, ["package.json"]);
});
