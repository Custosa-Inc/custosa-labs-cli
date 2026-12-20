/* T29 A1 CH-C11-1: a table named in code (captures.computeTableName) and the same table from the catalog
 * (catalogfacts.screenName, schema and table one by one) must come out as the same name, or core never matches the
 * two. Code hashed the whole schema.table when any part read as a token (letterToken) or a secret, while the catalog
 * screened each part on pg_name and the record-value screen only. Now both judge each part by one rule
 * (ids.nameHashed), the union of the two, so a part either side would hash is hashed on both. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { computeTableName } from "../lib/inspector/captures.mjs";
import { screenName } from "../lib/inspector/catalogfacts.mjs";
import { hashed } from "../lib/inspector/ids.mjs";

const KEY = Buffer.alloc(32, 7);
const TOKEN = "qwrtzxcvbnmlkjhgfdspqwrtzx";   // a letter run that reads as a random token
const SECRET = "ghp" + "_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5";   // built so no scanner reads a key here
const TABLES = ["fhirr4patientobservations", TOKEN, SECRET, "patients", "events_123456789012", "x111111111111"];
const SCHEMAS = ["public", TOKEN, "app"];

test("CH-C11-1: code and catalog name the same schema.table the same way", () => {
  for (const s of SCHEMAS) {
    for (const t of TABLES) {
      const catalog = `${screenName(s, KEY)}.${screenName(t, KEY)}`;
      assert.equal(computeTableName(KEY, `${s}.${t}`), catalog, `${s}.${t}`);
    }
  }
  for (const t of TABLES) assert.equal(computeTableName(KEY, t), screenName(t, KEY), t);
});

test("CH-C11-1: a part either side would hash is hashed on both, never sent plain", () => {
  for (const part of [TOKEN, SECRET, "events_123456789012"]) {
    assert.equal(screenName(part, KEY), hashed(KEY, part), part);
    assert.equal(computeTableName(KEY, `public.${part}`), `public.${hashed(KEY, part)}`, part);
  }
  // a name with an @ or a UUID never fits pg_name, so both sides hash it as before
  for (const name of ["jdoe@example.com", "t_0b9e8f1a-1c2d-4e5f-8a9b-0c1d2e3f4a5b"]) {
    assert.equal(screenName(name, KEY), hashed(KEY, name), name);
  }
});

/* cite.mjs sends an rls candidate's schema.table and a list field's columns as plain catalog names only; a part the
 * catalog hashes has no plain form, so the record is dropped (or the field unknown), never sent as written. */
test("CH-C11-1: a cited rls table or column the catalog would hash is never sent plain", async () => {
  const { citedFactRows } = await import("../lib/inspector/cite.mjs");
  const { mkdtempSync, mkdirSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const root = mkdtempSync(join(tmpdir(), "custosa-a1-cite-"));
  mkdirSync(join(root, "db"));
  writeFileSync(join(root, "db", "init.sql"), `create table public.${TOKEN} (\n  id uuid primary key,\n  ${TOKEN} uuid not null\n);\nalter table public.${TOKEN} enable row level security;\n`);
  const files = new Map([["db/init.sql", { path: "db/init.sql" }]]);
  const record = (candidate) => ({ rule: "rls", candidate,
    table: { value: "declared", file: "db/init.sql", line: 1, token: `create table ${candidate}` },
    rls_enabled: { value: "enabled", file: "db/init.sql", line: 5, token: "enable row level security" },
    per_user_columns: { value: [TOKEN], file: "db/init.sql", line: 3, token: `${TOKEN} uuid` } });
  const rows = await citedFactRows(root, files, KEY, [record(`public.${TOKEN}`)]);
  assert.ok(!JSON.stringify(rows).includes(TOKEN), JSON.stringify(rows));
});
