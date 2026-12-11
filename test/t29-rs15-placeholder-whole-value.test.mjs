// T29 RS15 (P2, T29-P1-C668): a placeholder is a whole-value shape, never a tail. isClearPlaceholder read any value
// whose last -, _ or . segment was 4 or more x's as a placeholder, whatever came before it. A live-shaped key whose
// random body happens to end in _xxxx or -XXXX (Google, OpenAI and Django alphabets hold - and _) gave no finding,
// a false pass. Now the x segment counts only when everything before it is short prefix words (sk_live_, tok.,
// xoxb-, sk-ant-api03-), so the whole value is the placeholder.
import { test } from "node:test";
import assert from "node:assert/strict";

const { scanSecrets } = await import("../lib/inspector/secrets.mjs");
const { isClearPlaceholder } = await import("../lib/inspector/secret-patterns.mjs");

const KEY = Buffer.alloc(32, 7);
const found = (line, path = "deploy/config.txt") =>
  scanSecrets([{ path, text: Buffer.from(line + "\n") }], { key: KEY }).secrets.map((s) => s.rule_id);
const B = "q7M2k9Zv4rLt8w1zPp6n3jRh5g0fWd2s7aKc9b4eT";
const DJANGO = "q7m2k9%v4r!t8w1z(p6n3j@h5g0f*d2s7a)c9b4e";

test("a live-shaped key whose random body ends in an x segment is a finding", () => {
  for (const tail of ["_x", "-x", "_xxxx", "-XXXX", "_xxxxxx", "-xxxxxxx"]) {
    const google = `AIzaSy${B.slice(0, 33 - tail.length)}${tail}`;
    assert.equal(google.length, 39, tail);
    assert.deepEqual(found(`const key = "${google}";`, "src/maps.js"), ["google-api-key"], tail);
    assert.deepEqual(found(`OPENAI_API_KEY=sk-proj-${B}T3BlbkFJ${B}${tail}`), ["openai-api-key"], tail);
    assert.deepEqual(found(`SECRET_KEY = '${DJANGO}${tail.toLowerCase()}'`, "settings.py"), ["django-secret-key"], tail);
    assert.deepEqual(found(`SESSION_SECRET=${B}${tail}`), ["generic-app-secret"], tail);
    assert.equal(isClearPlaceholder(`${B}${tail}`), false, tail);
  }
});

test("a whole-value x placeholder after short prefix words is still a placeholder", () => {
  for (const v of ["sk_live_xxxx", "tok.XXXX", "xxxx", "xoxb-xxxx-xxxx", "sk-ant-api03-xxxx", "AIzaSy-XXXX",
    "my_password_xxxx", "sk-proj-xxxx"]) {
    assert.equal(isClearPlaceholder(v), true, v);
  }
  // a short x segment after prefix words is chance, as before (T29-P2-C419)
  assert.equal(isClearPlaceholder("tok-xxx"), false);
  // a prefix segment with random text in it is not a prefix word
  for (const v of ["sk_live_4eC39HqLyjWD_xxxx", "tok.q7M2k9_xxxx", "abc123def4_xxxx"]) {
    assert.equal(isClearPlaceholder(v), false, v);
  }
  // the other clear forms are unchanged
  assert.equal(isClearPlaceholder("a1-your-key"), true);
  assert.equal(isClearPlaceholder("abcxxxxxxxxdef"), true);
  assert.equal(isClearPlaceholder("my_example_key"), true);
});
