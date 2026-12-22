/* T29 RS29 hosted (T29-P1-C849 item 2, ruled by C705 and C853): the setting fields carry no words.
 * - data_type is not screened (C853): a type name is structure, like a table or column name, and is sent as it is,
 *   built-in or user-defined. Only a name outside the data_type forms is hashed, as before.
 * - Each setting field keeps to its own allow-list (the fact schema's setting_boolean, setting_log_connections and
 *   setting_pgaudit_log): a value outside it leaves its row out with value_out_of_pattern, so core reads the query as
 *   truncated (unknown), never as a pass. */
import { test } from "node:test";
import assert from "node:assert/strict";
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
const sent = (query_id, rows) => toFactCatalog({ status: "ok", count: 0, reason: null, preflight: PRE,
  queries: [{ query_id, status: "ok", reason: null, rows }] }, { key: KEY }).catalog.queries.find((q) => q.query_id === query_id);

const CLEAR = ["text", "uuid", "character varying(255)[]", "timestamp(3) with time zone", "double precision[]",
  "numeric(10,2)", "\"char\"", "vector(1536)", "extensions.vector(1536)", "public.citext", "geometry", "jsonb"];
const USER = ["patient_status", "public.diagnosis_code", "hiv_positive[]", "\"Text\"", "mood(3)"];

test("RS29 (C853): a data type is sent as it is, built-in or user-defined, as table and column names are", () => {
  assert.equal(PRE.passed, true);
  const rows = [...CLEAR, ...USER].map((data_type, i) => ({ schema_name: "public", table_name: "t", column_name: `c${i}`, data_type }));
  const q = sent("table_columns", rows);
  assert.equal(q.status, "ok");
  assert.deepEqual(q.rows.map((r) => r.data_type), [...CLEAR, ...USER]);
  assert.ok(!q.rows.some((r) => r.data_type === hashed(KEY, "patient_status")));
});

const LOGGING = { log_connections: "on", log_disconnections: "on", log_statement: "none", log_parameter_max_length: 0,
  log_min_duration_statement: -1, role_statement_logging: 0, role_duration_logging: 0, role_parameter_logging: 0,
  sampled_logging: false, transaction_logging: false, role_sample_logging: 0, role_transaction_logging: 0,
  auto_explain_on: [], auto_explain_unseen: [], from_database: [], own_role_settings: false,
  statement_logging_roles: [], duration_logging_roles: [], parameter_logging_roles: [], sample_logging_roles: [],
  transaction_logging_roles: [] };

test("RS29: log_connections and log_disconnections keep to their own allow-lists", () => {
  for (const [k, v] of [["log_disconnections", "off"], ["log_disconnections", "ON"], ["log_connections", ""],
    ["log_connections", "receipt,authentication,authorization"], ["log_connections", "all"]]) {
    const q = sent("logging", [{ ...LOGGING, [k]: v }]);
    assert.equal(q.status, "ok", `${k}=${v}`);
    assert.equal(q.rows[0][k], v);
  }
  for (const [k, v] of [["log_disconnections", "patient"], ["log_disconnections", ""], ["log_connections", "jane_doe"],
    ["log_connections", "receipt,patient"], ["log_disconnections", "on, off"]]) {
    const q = sent("logging", [{ ...LOGGING, [k]: v }]);
    assert.equal(q.status, "truncated", `${k}=${v}`);
    assert.equal(q.reason, "value_out_of_pattern");
    assert.deepEqual(q.rows, []);
  }
});
