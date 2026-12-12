/* T29 RS32 (T29-P3-C1093): DDL inside a dollar-quoted body marks the chain conditional (core holds every replayed pass)
 * in every form Postgres takes, not only CREATE <object> with nothing between: CREATE OR REPLACE FUNCTION, VIEW,
 * PROCEDURE, TRIGGER and RULE, CREATE MATERIALIZED or RECURSIVE VIEW, CREATE UNLOGGED TABLE, CREATE CONSTRAINT or EVENT
 * TRIGGER, CREATE or ALTER PUBLICATION, ALTER DEFAULT PRIVILEGES, REASSIGN OWNED, and SET LOCAL or SESSION ROLE. Each
 * changes what a later read of the catalog sees when the function is called. The same forms at the top level of a file
 * are replayed as written and stay unconditional, and so does a body with no DDL or only a temporary table. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { conditionalDdl } from "../lib/inspector/replay.mjs";

const fn = (body) => `CREATE FUNCTION mk() RETURNS void LANGUAGE plpgsql AS $fn$ BEGIN ${body}; END $fn$;`;
const sqlFn = (body) => `CREATE OR REPLACE FUNCTION mk() RETURNS void LANGUAGE sql AS $$ ${body} $$;`;

const IN_BODY = [
  "CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql AS 'select null::uuid'",
  "create or replace function public.is_admin() returns boolean language sql as 'select true'",
  "CREATE OR REPLACE VIEW patients_v AS SELECT * FROM patients",
  "CREATE OR REPLACE PROCEDURE p() LANGUAGE sql AS 'select 1'",
  "CREATE PROCEDURE p() LANGUAGE sql AS 'select 1'",
  "CREATE TRIGGER tr BEFORE INSERT ON patients FOR EACH ROW EXECUTE FUNCTION f()",
  "CREATE OR REPLACE TRIGGER tr BEFORE INSERT ON patients FOR EACH ROW EXECUTE FUNCTION f()",
  "CREATE CONSTRAINT TRIGGER tr AFTER INSERT ON patients FOR EACH ROW EXECUTE FUNCTION f()",
  "CREATE EVENT TRIGGER et ON ddl_command_end EXECUTE FUNCTION f()",
  "CREATE RULE r AS ON SELECT TO patients DO INSTEAD SELECT * FROM other",
  "CREATE OR REPLACE RULE r AS ON INSERT TO patients DO INSTEAD NOTHING",
  "CREATE MATERIALIZED VIEW mv AS SELECT * FROM patients",
  "CREATE RECURSIVE VIEW rv (n) AS SELECT 1",
  "CREATE UNLOGGED TABLE u (id int)",
  "CREATE PUBLICATION pub FOR TABLE patients",
  "ALTER PUBLICATION supabase_realtime ADD TABLE patients",
  "ALTER MATERIALIZED VIEW mv OWNER TO anon",
  "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO anon",
  "REASSIGN OWNED BY app TO postgres",
  "DROP OWNED BY app",
  "drop  owned by app cascade",
  "SET LOCAL ROLE postgres",
  "SET SESSION ROLE postgres",
  "SET  local\n role service_role",
];

test("each DDL form inside a function body is conditional, in plpgsql and sql bodies", () => {
  for (const s of IN_BODY) {
    assert.equal(conditionalDdl(fn(s)), true, `plpgsql: ${s}`);
    assert.equal(conditionalDdl(sqlFn(s)), true, `sql: ${s}`);
  }
});

test("the same forms at the top level are replayed as written: not conditional", () => {
  const top = [
    "CREATE OR REPLACE VIEW patients_v AS SELECT * FROM patients;",
    "CREATE TRIGGER tr BEFORE INSERT ON patients FOR EACH ROW EXECUTE FUNCTION f();",
    "CREATE OR REPLACE TRIGGER tr BEFORE INSERT ON patients FOR EACH ROW EXECUTE FUNCTION f();",
    "CREATE MATERIALIZED VIEW mv AS SELECT * FROM patients;",
    "CREATE RULE r AS ON INSERT TO patients DO INSTEAD NOTHING;",
    "ALTER PUBLICATION supabase_realtime ADD TABLE patients;",
    "REASSIGN OWNED BY app TO postgres;",
    "DROP OWNED BY app;",
    "SET LOCAL ROLE postgres;",
    "CREATE OR REPLACE FUNCTION f() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;",
  ];
  for (const s of top) assert.equal(conditionalDdl(s), false, s);
});

test("a body with no DDL, or only a temporary table, stays unconditional", () => {
  const plain = [
    fn("NEW.updated_at = now(); RETURN NEW"),
    fn("CREATE TEMP TABLE scratch (id int)"),
    fn("CREATE TEMPORARY TABLE scratch (id int)"),
    fn("INSERT INTO audit (what) VALUES ('created or replaced view')"),
    fn("PERFORM set_config('app.role', 'x', true)"),
    sqlFn("SELECT 'SET LOCAL ROLE postgres'"),
  ];
  for (const s of plain) assert.equal(conditionalDdl(s), false, s);
});
