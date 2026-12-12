// T29 RS14 slice 7 (P2, C1130 low 1): a secret pattern may name the literals every match must hold. The scan runs
// that regex on a text only when one of them occurs, so each provider rule added to the set no longer costs a full
// regex pass over every file. Each inspectorOnly provider rule (slices 3 to 6) names its literals, and this file
// checks they are right: every top-level alternative of the rule's secret group holds one of them as required text
// (outside any group, class or optional character), so a rule that runs only when a literal occurs loses no match.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { scanSecrets, SecretPatternError } = await import("../lib/inspector/secrets.mjs");
const { DEFAULT_SECRET_PATTERNS } = await import("../lib/inspector/secret-patterns.mjs");

const configDir = realpathSync(mkdtempSync(join(tmpdir(), "custosa-rs14g-")));
const scan = (text, patterns) => scanSecrets([{ path: "src/a.ts", text }], { configDir, patterns }).secrets.map((s) => s.rule_id);

test("a pattern whose literals don't occur in the text is not run; one whose literal occurs is", () => {
  const pattern = { rule_id: "probe-key", regex: /(?<![A-Za-z0-9_])(?<secret>pk[0-9a-f]{32})(?![A-Za-z0-9_])/g, literals: ["pk"] };
  const value = "pk" + "0123456789abcdef".repeat(2);
  assert.deepEqual(scan(`K=${value}\n`, [pattern]), ["probe-key"]);
  assert.deepEqual(scan(`K=${value}\n`, [{ ...pattern, literals: ["zz"] }]), [], "no literal in the text: the regex is not run");
  assert.deepEqual(scan(`K=${value}\n`, [{ ...pattern, literals: ["zz", "pk"] }]), ["probe-key"], "any one literal is enough");
});

test("literals must be a non-empty list of non-empty strings, on a case-sensitive regex", () => {
  const base = { rule_id: "probe-key", regex: /pk[0-9]{4}/g };
  for (const literals of [[], [""], "pk", [1], [null]]) {
    assert.throws(() => scan("x", [{ ...base, literals }]), SecretPatternError, JSON.stringify(literals));
  }
  assert.throws(() => scan("x", [{ ...base, regex: /pk[0-9]{4}/gi, literals: ["pk"] }]), SecretPatternError, "an i regex can't use case-sensitive literals");
});

/* The depth-0 text of each top-level alternative of the secret group: characters inside a nested group or a class,
 * escapes of non-literal classes, and a character made optional by ?, * or {0, are replaced by a break (\u0000). */
function alternatives(source) {
  const at = source.indexOf("(?<secret>");
  assert.ok(at >= 0, "no secret group");
  const alts = [""];
  let depth = 0, i = at + "(?<secret>".length;
  const put = (s) => { alts[alts.length - 1] += s; };
  for (; i < source.length; i++) {
    const c = source[i];
    if (c === "\\") {
      const n = source[i + 1]; i++;
      if (depth === 0) put(/[A-Za-z0-9]/.test(n) ? "\u0000" : n);
      continue;
    }
    if (c === "[") { // skip a class
      for (i++; i < source.length && source[i] !== "]"; i++) if (source[i] === "\\") i++;
      if (depth === 0) put("\u0000");
      continue;
    }
    if (c === "(") { depth++; if (depth === 1) put("\u0000"); continue; }
    if (c === ")") { if (depth === 0) break; depth--; continue; }
    if (depth > 0) continue;
    if (c === "|") { alts.push(""); continue; }
    if (c === "?" || c === "*" || (c === "{" && source[i + 1] === "0")) {
      // the character before is optional: drop it
      const a = alts[alts.length - 1]; alts[alts.length - 1] = a.slice(0, -1) + "\u0000";
      if (c === "{") while (i < source.length && source[i] !== "}") i++;
      continue;
    }
    if (c === "{" || c === "+") { if (c === "{") while (i < source.length && source[i] !== "}") i++; put("\u0000"); continue; }
    if (c === "." || c === "^" || c === "$") { put("\u0000"); continue; }
    put(c);
  }
  return alts;
}

test("every inspectorOnly provider rule names literals, and each alternative of its secret group requires one", () => {
  // A provider rule: inspectorOnly, a case-sensitive regex, and nothing beyond the plain keys (no validate or context).
  const PLAIN = ["rule_id", "regex", "placeholders", "inspectorOnly", "literals"];
  const providers = DEFAULT_SECRET_PATTERNS.filter((p) => p.inspectorOnly && p.regex.flags === "g"
    && Object.keys(p).every((k) => PLAIN.includes(k)));
  assert.ok(providers.length >= 43, `${providers.length} provider rules`);
  for (const p of providers) {
    assert.ok(Array.isArray(p.literals) && p.literals.length > 0, `${p.rule_id} names no literals`);
    for (const alt of alternatives(p.regex.source)) {
      assert.ok(p.literals.some((l) => alt.includes(l)), `${p.rule_id}: no literal is required by ${JSON.stringify(alt)}`);
    }
  }
});

test("the literal check itself refuses an optional or classed literal", () => {
  assert.deepEqual(alternatives("(?<secret>ab?c[0-9]+|x(?:yz)w)").map((a) => a.split("\u0000").filter(Boolean)), [["a", "c"], ["x", "w"]]);
  assert.deepEqual(alternatives("(?<secret>do[opr]_v1_[0-9a-f]{64})").map((a) => a.split("\u0000").filter(Boolean)), [["do", "_v1_"]]);
  assert.deepEqual(alternatives("(?<secret>dt0c01\\.[A-Z0-9]{24}\\.)").map((a) => a.split("\u0000").filter(Boolean)), [["dt0c01.", "."]]);
});
