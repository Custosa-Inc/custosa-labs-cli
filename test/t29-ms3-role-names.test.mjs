/* T29 MS3 (role-name half): logging.sql names the login roles behind each count of role logging settings, so core can
 * put a fail on the role. Only names are sent, never a setting's value: a name that fits pg_name goes as it is, and a
 * name the value screen would refuse (an email here) is hashed, as every catalog name is. Like every v1 query's row,
 * one without the new columns fails the query: the shipped query always returns them. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { toFactCatalog } from "../lib/inspector/catalogfacts.mjs";
import { judgePreflight } from "../lib/inspector/catalog.mjs";
import { hashed } from "../lib/inspector/ids.mjs";

const KEY = "test-install-key";
const PRE = judgePreflight({
  role: "phisc_ro", session_role: "phisc_ro", database: "postgres", system_identifier: "7", settings_mismatched: [],
  superuser: false, bypassrls: false, replication: false, createrole: false, readable_tables: 0, writable_tables: 0,
  extension_relations_readable: [], catalog_tables: [], predefined_roles: [], dangerous_functions: [],
  catalog_extensions: [], owned_objects: 0, definer_functions_executable: 0, readable_large_objects: 0,
  lo_compat_privileges: false, write_relations: 0, write_large_objects: 0, write_schemas: 0, write_database: 0,
  write_default_privileges: 0, write_createdb: 0, write_foreign_servers: 0, write_fdw: 0, user_casts: 0,
  user_casts_implicit: 0, user_operators: 0,
});
const sent = (rows) => toFactCatalog({ status: "ok", count: 0, reason: null, preflight: PRE,
  queries: [{ query_id: "logging", status: "ok", reason: null, rows }] }, { key: KEY }).catalog.queries[0];
const NAMES = ["statement_logging_roles", "duration_logging_roles", "parameter_logging_roles", "sample_logging_roles",
  "transaction_logging_roles"];
const BASE = { log_connections: "on", log_disconnections: "on", log_statement: "none", log_parameter_max_length: 0,
  log_min_duration_statement: -1, role_statement_logging: 2, role_duration_logging: 0, role_parameter_logging: 0,
  sampled_logging: false, transaction_logging: false, role_sample_logging: 0, role_transaction_logging: 1,
  auto_explain_on: [], auto_explain_unseen: [], from_database: [], own_role_settings: false,
  ...Object.fromEntries(NAMES.map((k) => [k, []])) };

test("MS3: the role names are sent, a screened one hashed", () => {
  assert.equal(PRE.passed, true);
  const q = sent([{ ...BASE, statement_logging_roles: ["app_user", "jane.doe@example.com"],
    transaction_logging_roles: ["reporter"] }]);
  assert.equal(q.status, "ok");
  assert.deepEqual(q.rows[0].statement_logging_roles, ["app_user", hashed(KEY, "jane.doe@example.com")]);
  assert.deepEqual(q.rows[0].transaction_logging_roles, ["reporter"]);
  assert.deepEqual(NAMES.filter((k) => !Array.isArray(q.rows[0][k])), []);
});

test("MS3: a row without the name columns fails the query, as any v1 row missing a column does", () => {
  const old = { ...BASE };
  for (const k of NAMES) delete old[k];
  assert.equal(sent([old]).status, "failed");
});

test("MS3: the shipped logging.sql returns the five name columns, last and in the schema's order", () => {
  const sql = readFileSync(new URL("../rules/queries/logging.sql", import.meta.url), "utf8");
  const select = sql.slice(0, sql.indexOf("\n FROM (SELECT"));
  assert.match(select, /x\.own_role_settings,\s+x\.statement_logging_roles, x\.duration_logging_roles, x\.parameter_logging_roles, x\.sample_logging_roles,\s+x\.transaction_logging_roles\s*$/);
});
