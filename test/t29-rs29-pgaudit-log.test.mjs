/* T29 tracker RS29 (T29-P3-C1163, C1164): pgaudit_log is read with current_setting('pgaudit.log', true). With pgaudit
 * not loaded the name is a placeholder, and Postgres keeps any string set on it (ALTER DATABASE ... SET pgaudit.log),
 * so words could leave the machine inside the setting pattern. A real pgaudit takes only its class names, so the
 * audit row is sent only when every token is one (read, write, function, role, ddl, misc, misc_set, all, none, each
 * with an optional "-", any case); any other value leaves the row out with value_out_of_pattern. T29-P2-C1094 med 1:
 * with pgaudit not loaded core reads no setting (the row says no table is logged), so pgaudit_log is sent as "" and
 * the row stays; only a loaded pgaudit's value is checked by the grammar, which a real pgaudit already enforces. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { toFactCatalog } from "../lib/inspector/catalogfacts.mjs";
import { judgePreflight } from "../lib/inspector/catalog.mjs";

const PRE = judgePreflight({
  role: "phisc_ro", session_role: "phisc_ro", database: "postgres", system_identifier: "7", settings_mismatched: [],
  superuser: false, bypassrls: false, replication: false, createrole: false, readable_tables: 0, writable_tables: 0,
  extension_relations_readable: [], catalog_tables: [], predefined_roles: [], dangerous_functions: [],
  catalog_extensions: [], owned_objects: 0, definer_functions_executable: 0, readable_large_objects: 0,
  lo_compat_privileges: false, write_relations: 0, write_large_objects: 0, write_schemas: 0, write_database: 0,
  write_default_privileges: 0, write_createdb: 0, write_foreign_servers: 0, write_fdw: 0, user_casts: 0,
  user_casts_implicit: 0, user_operators: 0,
});
const ROW = { pgaudit_installed: false, audit_role: null, audited_tables: [], server_value_hidden: false, log_parameter: false };
const audit = (pgaudit_log, pgaudit_installed = true) => {
  const out = toFactCatalog({ status: "ok", count: 0, reason: null, preflight: PRE, queries: [
    { query_id: "audit", status: "ok", reason: null, rows: [{ ...ROW, pgaudit_installed, pgaudit_log }] }] }, { key: "test-install-key" });
  return out.catalog.queries.find((q) => q.query_id === "audit");
};

test("RS29: with pgaudit loaded, pgaudit_log made of pgaudit's class names is sent as it is", () => {
  assert.equal(PRE.passed, true);
  for (const v of ["", "all", "none", "read, write", "ddl,role", "ALL, -MISC", "write,function,misc_set", "-read"]) {
    const q = audit(v);
    assert.equal(q.status, "ok", v);
    assert.equal(q.rows[0].pgaudit_log, v);
  }
});

test("RS29: with pgaudit loaded, any other word in pgaudit_log leaves the audit row out (value_out_of_pattern)", () => {
  for (const v of ["jane_doe", "read, jane", "all,dob-1984-03-02", "write, Smith", "readx", "--read", "misc set"]) {
    const q = audit(v);
    assert.equal(q.status, "truncated", v);
    assert.equal(q.reason, "value_out_of_pattern", v);
    assert.deepEqual(q.rows, [], v);
  }
});

test("RS29: with pgaudit not loaded, the audit row is sent with pgaudit_log blank, whatever was set (T29-P2-C1094)", () => {
  for (const v of ["", "all", "read, write", "jane_doe", "all,dob-1984-03-02", "misc set"]) {
    const q = audit(v, false);
    assert.equal(q.status, "ok", v);
    assert.equal(q.rows.length, 1, v);
    assert.equal(q.rows[0].pgaudit_installed, false, v);
    assert.equal(q.rows[0].pgaudit_log, "", v);
  }
});
