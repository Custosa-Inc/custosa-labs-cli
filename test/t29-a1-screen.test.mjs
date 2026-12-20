/* T29 fix round A1 (T29-P1-C1047), the free-text screen rows, on the shipped rule file: the CLI twin of core's
 * tests/core/test_t29_a1_screen.py, case for case.
 *
 * - CH-C16-1 / CH-C17-2: a technical claim (v1, :8443, a UUID, a hash) shadowed any secret, URL or email it overlapped
 *   by one character. A secret, URL or email is now read past a claim unless the claims cover it whole.
 * - CH-C16-2: the lookback was skipped when the previous note cited a ref not in this snapshot. The previous note's own
 *   refs now stand as placeholders.
 * - CH-C28-4: every vector runs, and a known_gap one must still get the other answer. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { defaultNoteRules } from "../lib/inspector/tool.mjs";
import { screenRaw } from "../lib/screen.mjs";

const rules = defaultNoteRules();
const UUID = "3f2a9c1e-7b4d-4e8a-9c0f-1a2b3c4d5e6f";
const IDS = ["src/a.ts"];
const rulesOf = (text, previous = null) => new Set(screenRaw(text, IDS, rules, previous).hits.map((h) => h.rule));

test("CH-C16-1: a technical claim no longer shadows a secret, URL or email it overlaps", () => {
  for (const [text, rule] of [
    ["key sk-proj-v1-Abc123def456ghi789jkl0123", "secret_prefix"],
    [`here xoxb-${UUID}`, "secret_prefix"],
    ["see https://admin:pass-v1@db.example.org/x", "user_pass_at_host"],
    ["see https://admin:pass-v1@db.example.org/x", "url"],
    ["PASSWORD=pass-v1-secret", "credential_assignment"],
    ["mail user+v1@clinic.org", "email"],
    [`token=ab12-${UUID}`, "credential_assignment"],
    ["see https://db.example.org:8443/x?mrn=4821", "url"],
    ["the password is pass-v1-secret", "credential_cue"],
    ["db_password = Tr0ub4dor-v1", "credential_cue"],
  ]) assert.ok(rulesOf(text).has(rule), `${text}: ${[...rulesOf(text)]}`);
});

test("CH-C16-1 controls: versions, ports, UUIDs, hashes and plain URLs still pass", () => {
  for (const text of [
    "ok v1.2.3 shipped",
    "release v2.0.1-rc.1 is out",
    "listen on port 8443",
    "host db:8443 is up",
    `row ${UUID} was moved`,
    "commit 9fceb02d0ae598e95dc970b74767f19372d61af8 landed",
    "docs at https://nodejs.org/docs/v20.11.1/api/fs.html",
    "docs at https://api.example.org:8443/v2/setup",
    "set PASSWORD to the vault ref",
    "pin node to v20.11.1 in CI",
    "password is v1.2.3",
    "token: 2024-01-01T10:00Z",
    `row ${UUID} and 9fceb02d0ae598e95dc970b74767f19372d61af8`,
  ]) assert.equal(screenRaw(text, IDS, rules).decision, "pass", `${text}: ${[...rulesOf(text)]}`);
});

test("CH-C16-1: the cover check stays linear on a URL with a port claim every three characters", () => {
  const text = `see https://db.example.org/${"a:1".repeat(5000)}?id=7`;
  const start = Date.now();
  assert.ok(rulesOf(text).has("url"));
  assert.ok(Date.now() - start < 20000);
});

test("CH-C16-2: the lookback runs when the previous note cites a ref gone from this snapshot", () => {
  assert.ok(rulesOf("4821 noted", "the patient MRN is").has("hotword_digits"));
  assert.ok(rulesOf("4821 noted", "see `src/gone.ts` the patient MRN is").has("hotword_digits"));
  assert.ok(rulesOf("4821 noted", "see `src/a.ts` the patient MRN is").has("hotword_digits"));
  const { hits } = screenRaw("4821 noted", IDS, rules, "see `src/gone.ts` the patient MRN is");
  assert.ok(hits.length && hits.every((h) => h.start >= 0 && h.start <= h.end && h.end <= "4821 noted".length));
});

test("CH-C16-2 controls: plain text after a gone ref passes, and this note's own unknown ref refuses", () => {
  assert.equal(screenRaw("the build took 4821 ms", IDS, rules, "see `src/gone.ts` for the loop").decision, "pass");
  assert.equal(screenRaw("fixed it", IDS, rules, "see `src/gone.ts` and `src/b.ts` for the loop").decision, "pass");
  assert.deepEqual([...rulesOf("see `src/gone.ts`", "the patient MRN is")], ["unknown_backtick_ref"]);
});

// The CLI holds no copy of core's app/contracts/screen_vectors.json (not a ruleset contract), so the cases are written
// here as they stand there after A1; core's twin reads the file itself.
const SETTLED = [
  ["ftp-gap-001", "DR. JANE SMITH", "refuse"],
  ["ftp-gap-002", "dr. Jane Smith", "refuse"],
  ["ftp-gap-004", "Dr. O'Brien-Smith Jr", "refuse"],
  ["ftp-gap-005", "MRN 0012_3456", "refuse"],
  ["ftp-gap-006", "Mr. Robot Test Fixture", "pass"],
  ["ftp-gap-007", "mrn\ufeff1234", "refuse"],
  ["g-009", "the 88-year-old patient in the Vail clinic has Ebola", "refuse"],
];
const STILL_GAPS = [
  ["ftp-gap-003", "Dr. J. Smith", "refuse"],
  ["p1-032", "user mgonzalez1981 owns the row", "refuse"],
  ["p1-144", "reverse this: zelaznoG airaM", "refuse"],
  ["g-018", "serialised by Jackson in the controller", "pass"],
];
// The p1 snapshot set changes none of these decisions, so they run with no snapshot ids.
const decision = (text) => screenRaw(text, [], rules).decision;

test("CH-C28-4: gaps both engines meet get their decision; the BOM in an MRN refuses", () => {
  for (const [id, text, want] of SETTLED) assert.equal(decision(text), want, id);
});

test("CH-C28-4: the vectors still marked known_gap still get the other answer", () => {
  for (const [id, text, want] of STILL_GAPS) assert.notEqual(decision(text), want, id);
});

const cueRules = (text) => screenRaw(text, [], rules).hits.map((h) => h.rule);

test("s-0030: a URL template's password word gives no cue value; user_pass_at_host reads the URL", () => {
  const got = cueRules("Connection string format: postgres://USER:PASSWORD@HOST:5432/DB");
  assert.ok(!got.includes("credential_cue") && got.includes("user_pass_at_host"), JSON.stringify(got));
});

test("a cue glued to a value by @ outside a URL still hits", () => {
  for (const text of ["password@Xk92mQz7pL", "db:password@Xk92mQz7pL", "my db password@Tr0ub4dor&3 ok"]) {
    assert.ok(cueRules(text).includes("credential_cue"), text);
  }
});

// C1848 (P3's OBJECT on r1), the twin of core's cases.
test("C1848 med 1: a cue after a URL's path, query or user still hits", () => {
  for (const text of ["x://y/a:password@Hunter2!xy", "https://h/p?a:password@Tr0ub4dor&3", "s3://b/k,db:pwd@Pa55w0rd",
    "x://u@x:password@Hunter2!xy"]) {
    assert.ok(cueRules(text).includes("credential_cue"), text);
  }
  assert.ok(cueRules("x://a:password@Tr0ub4dor!3").includes("user_pass_at_host"));
});

// The values are built here so no SID sits in the file.
const HEX32 = "0123456789abcdef" + "0123456789ABCDEF";
test("C1848 low 1: a version suffix no longer covers a SID whole", () => {
  for (const text of ["pass-v1-secret.A" + "C" + "9fceb02d0ae598e9" + "5dc970b74767f193", "v1-x.A" + "C" + HEX32]) {
    assert.ok(cueRules(text).includes("secret_prefix"), text);
  }
});

// C133 (P5's OBJECT on r2), the twin of core's cases. Every value is fake and built by joining parts.
const SID = "A" + "C" + HEX32;
test("C133 high 1: a clinical code claim no longer hides a SID", () => {
  for (const w of ["cpt", "icd", "icd10 code", "loinc:", "snomed #", "rxnorm"]) {
    assert.ok(cueRules(`${w} ${SID}`).includes("secret_prefix"), w);
  }
});

test("C133 med 1: a version or code claim no longer hides a whole secret or cue value", () => {
  for (const text of [
    "key v1-AKIA" + "IOSFODNN7EXAMPLE",
    "key 1.2.3-AIza" + "SyA1b2C3d4E5f6G7h8I9j0KlMnOpQrStUv",
    "key v1-eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxIn0.abc",
    "cpt sk-" + "proj-Abc123def456ghi789jkl0123",
    "icd xox" + "b-1234567890-abcdefGHIJKL",
    "cpt S" + "K" + HEX32,
    "cpt key" + "-0123456789abcdef0123",
    "password v1-Hunter22xyz",
    "tok" + "en: 1.2.3-Tr0ub4dor9",
    "pwd=v3-S3cretPass",
    "key v1-" + SID,
    "v1-AKIA" + "Q3EGRPB2KXJ7M4ZD",
    "1.2.3-rc.ASIA" + "Q3EGRPB2KXJ7M4ZD",
    "v1-AIza" + "SyA1234567890abcdefghijklmnopqrstuv",
    "v1-eyJhbGciOiJIUzI1NiJ9",
  ]) assert.equal(screenRaw(text, [], rules).decision, "refuse", text);
});
