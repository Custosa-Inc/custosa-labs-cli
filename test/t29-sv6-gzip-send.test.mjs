/* SV6: a large evaluate body leaves gzipped (Content-Encoding: gzip), made once per evaluate() call and sent again
 * byte for byte on each retry; a small one, and every sign-in call, leaves as plain JSON. And the test harnesses that
 * scan what was sent for planted values read the unpacked words: a gzipped leak is seen, an unreadable body is an error. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync, gzipSync } from "node:zlib";
import { evaluate, post, revokeToken, MAX_BODY_BYTES } from "../lib/inspector/client.mjs";
import { EVALUATE_OK, sentText, stub } from "./stub-evaluator.mjs";

const TOKEN = `phisc_${"a".repeat(43)}`;
const GUARD = fileURLToPath(new URL("./blackbox/guard.mjs", import.meta.url));
const THRESHOLD = 16 * 1024;
const err = (error, extra = {}) => ({ error, next_step: "Words.", correlation_id: "corr_12345678", ...extra });
/* A body whose JSON is exactly `bytes` long. */
const bodyOf = (bytes) => { const b = { goal: "check", fact_document: { pad: "" } }; b.fact_document.pad = "é" + "x".repeat(bytes - JSON.stringify(b).length - 2); return b; };

/* A fetch that keeps each request's headers and bytes and answers from `answers` (the last one again past its end). */
function wire(answers) {
  const sent = [];
  const fetch = async (url, init) => {
    sent.push({ url, headers: init.headers, body: init.body });
    const a = answers[Math.min(sent.length, answers.length) - 1];
    return new Response(JSON.stringify(a.json), { status: a.status });
  };
  return { sent, fetch };
}
const OK = { status: 200, json: EVALUATE_OK };
const opts = (fetch, extra = {}) => ({ token: TOKEN, baseUrl: "https://e.example", fetch, sleep: async () => {}, ...extra });

test("SV6: a body of 16 KiB or more is sent gzipped and unpacks to the same JSON; a smaller one is sent as it is", async () => {
  const { sent, fetch } = wire([OK]);
  const small = bodyOf(THRESHOLD - 1), large = bodyOf(THRESHOLD);
  assert.equal(Buffer.byteLength(JSON.stringify(large)), THRESHOLD);
  assert.equal((await evaluate(small, opts(fetch))).ok, true);
  assert.equal((await evaluate(large, opts(fetch))).ok, true);
  assert.equal(sent[0].headers["content-encoding"], undefined);
  assert.equal(Buffer.from(sent[0].body).toString("utf8"), JSON.stringify(small));
  assert.equal(sent[1].headers["content-encoding"], "gzip");
  assert.equal(gunzipSync(sent[1].body).toString("utf8"), JSON.stringify(large));
  assert.ok(sent[1].body.length < THRESHOLD / 10);
  for (const s of sent) {
    assert.equal(s.headers["content-type"], "application/json");
    assert.equal(s.headers.authorization, `Bearer ${TOKEN}`);
  }
});

test("SV6: over HTTP the evaluator gets the gzipped bytes with their own length", async () => {
  const s = await stub(() => OK);
  try {
    const body = bodyOf(200_000);
    assert.equal((await evaluate(body, { token: TOKEN, baseUrl: s.url })).ok, true);
    const [c] = s.calls;
    assert.equal(c.headers["content-encoding"], "gzip");
    assert.ok(Number(c.headers["content-length"]) > 0 && Number(c.headers["content-length"]) < 5_000);
    assert.deepEqual(c.body, body);
  } finally { await s.close(); }
});

test("SV6: the body is made once per call: every retry sends the identical bytes under the same key", async () => {
  const { sent, fetch } = wire([{ status: 503, json: err("unavailable", { retry_after_seconds: 1 }) },
    { status: 429, json: err("rate_limited", { retry_after_seconds: 1 }) }, OK]);
  let made = 0;
  const body = bodyOf(50_000);
  Object.defineProperty(body, "toJSON", { value() { made++; return { goal: this.goal, fact_document: this.fact_document }; } });
  assert.equal((await evaluate(body, opts(fetch))).ok, true);
  assert.equal(sent.length, 3);
  assert.equal(made, 1, "the JSON is written once, not once per attempt");
  for (const s of sent) {
    assert.equal(s.headers["content-encoding"], "gzip");
    assert.ok(Buffer.from(s.body).equals(Buffer.from(sent[0].body)));
    assert.equal(s.headers["Idempotency-Key"], sent[0].headers["Idempotency-Key"]);
  }
});

test("SV6: the size limit is on the JSON, not on what gzip makes of it", async () => {
  const { sent, fetch } = wire([OK]);
  assert.equal((await evaluate(bodyOf(MAX_BODY_BYTES), opts(fetch))).ok, true);
  const out = await evaluate(bodyOf(MAX_BODY_BYTES + 1), opts(fetch));
  assert.equal(out.body.error, "too_large");
  assert.equal(sent.length, 1, "nothing was sent for the body past the limit");
});

test("SV6: an evaluator that can't read the gzipped body is never sent a plain copy", async () => {
  const { sent, fetch } = wire([{ status: 400, json: err("invalid_fact_document", { at: "" }) }]);
  const out = await evaluate(bodyOf(50_000), opts(fetch));
  assert.equal(out.body.error, "invalid_fact_document");
  assert.equal(sent.length, 1);
});

test("SV6: sign-in and revoke calls are never gzipped, whatever their size", async () => {
  const { sent, fetch } = wire([{ status: 200, json: {} }]);
  await post("https://e.example", "/v1/device/poll", { device_code: "x".repeat(50_000) }, { fetch });
  await revokeToken({ token: TOKEN, baseUrl: "https://e.example", fetch });
  assert.deepEqual(sent.map((s) => [s.headers["content-encoding"], typeof s.body]), [[undefined, "string"], [undefined, "string"]]);
});

// --- The scans of what was sent still see the words ---------------------------------------------------------------------
const PLANTED = "CANARYsv6planted";

test("SV6: the stub evaluator's calls show a value planted in a gzipped body, and it refuses a body it can't read", async () => {
  const s = await stub(() => OK);
  try {
    const body = bodyOf(50_000);
    body.fact_document.leak = PLANTED;
    await evaluate(body, { token: TOKEN, baseUrl: s.url });
    assert.equal(s.calls[0].headers["content-encoding"], "gzip");
    assert.ok(JSON.stringify(s.calls[0].body).includes(PLANTED));
  } finally { await s.close(); }
  const packed = gzipSync(PLANTED);
  assert.equal(sentText({ "content-encoding": "gzip" }, [packed.subarray(0, 7), packed.subarray(7)]), PLANTED);
  assert.equal(sentText({}, [Buffer.from(PLANTED)]), PLANTED);
  assert.throws(() => sentText({ "content-encoding": "gzip" }, [packed.subarray(0, 12)]));
  assert.throws(() => sentText({ "content-encoding": "br" }, [packed]));
});

test("SV6: the black-box guard logs a gzipped body's words, through fetch and through node:https", () => {
  const log = join(realpathSync(mkdtempSync(join(tmpdir(), "custosa-sv6-guard-"))), "log.jsonl");
  const script = `
    import { gzipSync } from "node:zlib";
    import https from "node:https";
    const gz = gzipSync(${JSON.stringify(PLANTED)}), headers = { "content-encoding": "gzip" };
    await fetch("https://e.example/v1/evaluate", { method: "POST", headers, body: gz });
    await fetch("https://e.example/v1/evaluate", { method: "POST", body: gz });
    await fetch("https://e.example/v1/evaluate", { method: "POST", headers, body: gz.subarray(0, 12) });
    await fetch("https://e.example/v1/evaluate", { method: "POST", headers: { "content-encoding": "br" }, body: gz });
    const req = https.request("https://e.example/v1/evaluate", { method: "POST", headers });
    req.on("error", () => {}); req.end(gz);`;
  const env = { PATH: process.env.PATH, PHISC_BB_LOG: log };
  const r = spawnSync(process.execPath, ["--import", GUARD, "--input-type=module", "-e", script], { env, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const bodies = readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l)).filter((e) => e.kind === "http").map((e) => e.body);
  assert.equal(bodies.length, 5);
  assert.equal(bodies[0], PLANTED);
  assert.ok(!bodies[1].includes(PLANTED));
  assert.throws(() => JSON.parse(bodies[1]), "packed bytes sent without the header are never readable JSON (harness.mjs refuses them)");
  assert.deepEqual(bodies.slice(2, 4), ["[unreadable body]", "[unreadable body]"]);
  assert.equal(bodies[4], PLANTED);
});
