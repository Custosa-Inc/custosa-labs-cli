import { test } from "node:test";
import assert from "node:assert/strict";
import { keyMatcher } from "../lib/inspector/workspaces.mjs";

/* T29-P5-C348 med 2: the cost of an import doesn't grow with the config. Work is counted in reads of the config's own
 * values, not in seconds: every key is read once to index it, whatever the number of imports. */
test("the keys of a paths, exports or imports map are walked once, whatever the number of imports", () => {
  let walks = 0;
  const map = new Proxy(Object.fromEntries(Array.from({ length: 500 }, (_, i) => [`@k${i}/*`, [`./x${i}/*`]])),
    { ownKeys: (t) => { walks += 1; return Reflect.ownKeys(t); } });
  let values = 0;
  const match = keyMatcher(map, (v) => { values += 1; return v; });
  for (let i = 0; i < 1000; i += 1) {
    assert.deepEqual(match(`@k7/p${i}`), { targets: ["./x7/*"], star: `p${i}` });
    assert.equal(match(`@none/p${i}`), null);
  }
  assert.deepEqual([walks, values], [1, 1]);
});
test("the entry matched is TypeScript's: exact, else the longest text before the *, the first written of equals", () => {
  const match = keyMatcher({ "*": "any", "@a/*": "a", "@a/b/*": "ab", "@a/b/c": "exact", "@a/*/end": "tail", "@z/*-x": "first", "@z/*x": "second" }, (v) => v);
  const of = (text) => { const m = match(text); return m && [m.targets, m.star]; };
  assert.deepEqual(of("@a/b/c"), ["exact", null]);
  assert.deepEqual(of("@a/b/d"), ["ab", "d"]);
  assert.deepEqual(of("@a/q"), ["a", "q"]);
  assert.deepEqual(of("@a/q/end"), ["a", "q/end"]);
  assert.deepEqual(of("@z/1-x"), ["first", "1"]);
  assert.deepEqual(of("@z/1x"), ["second", "1"]);
  assert.deepEqual(of("lodash"), ["any", "lodash"]);
  assert.equal(keyMatcher({ "@a/*z": "a" }, (v) => v)("@a/"), null);
});
