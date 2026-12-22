/* A local stub evaluator for the inspector tests (client, sign-in, tool): an HTTP server on 127.0.0.1 with a handler per
 * test. It records every request. Never a real service. */
import { createServer } from "node:http";
import { gunzipSync } from "node:zlib";
import { SessionStore } from "../lib/inspector/sessions.mjs";

export const EVALUATE_OK = Object.freeze({
  goal: "check", status: "in_progress", session: "ps_abcdefghijklmnopqrstuv", ruleset_id: "2026-10-20.0123abcd",
  registry_id: "2026-10-20.89abcdef", headline: "Readiness score: 3 findings.", is_fetch_only: false, charged_units: 0,
  next_step: "Answer the questions.", notice: "", correlation_id: "corr_12345678",
});

/* The text of a request body from its raw chunks (Buffers), unpacked when it was sent gzipped (T29 SV6), so a test that
 * looks for a value in what was sent reads the words, never packed bytes. Any other encoding, or a body that doesn't
 * unpack, throws: a body nobody can read is never scanned as if it were clean. */
export function sentText(headers, chunks) {
  const raw = Buffer.concat(chunks);
  const encoding = headers["content-encoding"];
  if (encoding !== undefined && encoding !== "gzip") throw new Error(`the stub evaluator can't read a ${encoding} body`);
  return (encoding === "gzip" ? gunzipSync(raw) : raw).toString("utf8");
}

/* A stub evaluator: `handler(req, body)` -> {status, json, headers}, or a Promise of it. Records every request. */
export async function stub(handler) {
  const calls = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => { chunks.push(c); });
    req.on("end", () => {
      const raw = sentText(req.headers, chunks);
      const call = { method: req.method, url: req.url, headers: req.headers, body: raw ? JSON.parse(raw) : null };
      calls.push(call);
      // a handler may answer later (a Promise), as a slow evaluator does (T29-P1-C1141)
      Promise.resolve(handler(call, calls.length)).then((given) => {
        const out = given ?? { status: 500, json: { error: "internal_error", next_step: "x", correlation_id: "corr_12345678" } };
        res.writeHead(out.status, { "content-type": "application/json", ...(out.headers ?? {}) });
        res.end(out.raw ?? JSON.stringify(out.json));
      });
    });
  });
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  const url = `http://127.0.0.1:${server.address().port}`;
  return { url, calls, close: () => new Promise((ok) => server.close(ok)) };
}


/* For tool tests that start mid-session: a root takes a session id the test sends by name as its own, as if an earlier
 * check on that root had given it (T29-P3-C1559 med 1: an evaluation takes only a session its root knows). An id that
 * another root of this store already holds stays that root's. The session rules themselves are tested without this,
 * in t29-cl8-sessions. `options`: SessionStore's (now, to share a test's clock). */
export function knownSessions(options = {}) {
  const store = new SessionStore(options);
  const pick = store.pick.bind(store);
  store.pick = (root, given, opts) => {
    const owner = typeof given === "string" ? store.ownerOf(given) : null;
    if (typeof given === "string" && !store.entry(root, given) && (!owner || owner === root)) store.record(root, given);
    return pick(root, given, opts);
  };
  return store;
}
