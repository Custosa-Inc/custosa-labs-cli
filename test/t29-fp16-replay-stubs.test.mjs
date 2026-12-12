// T29 FP16 r2 (P2 C1107 med 1): a plain migration set gets Supabase's stubs, and so supabase_auth_admin and
// supabase_storage_admin, only when its SQL names Supabase's roles or functions. A word in a comment or a quoted value
// names nothing. With FP16 those roles decide whether auth, storage, cron and the rest are read, so a plain Postgres
// app with "authenticated" in a comment would have its patient table in cron hidden. Dollar-quoted bodies are read the
// same way (their own comments and values set aside), so a function that calls auth.uid() still gets its stubs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { stubsFor } from "../lib/inspector/replay.mjs";

const plain = (up) => stubsFor({ kind: "plain", files: [{ up }] });
const TABLE = "CREATE SCHEMA cron;\nCREATE TABLE cron.patient_charts (id bigint PRIMARY KEY, mrn text);\n";

test("a Supabase word only in a comment or a quoted value gives a plain set no stubs", () => {
  assert.equal(plain(`-- only authenticated staff read charts\n${TABLE}`), "");
  assert.equal(plain(`/* anon users never see this; see auth.users */\n${TABLE}`), "");
  assert.equal(plain(`${TABLE}CREATE TABLE logins (id int, state text CHECK (state IN ('new', 'authenticated')));`), "");
  assert.equal(plain(`${TABLE}COMMENT ON TABLE cron.patient_charts IS 'read by service_role only';`), "");
  assert.equal(plain(`${TABLE}CREATE FUNCTION f() RETURNS text LANGUAGE sql AS $$ SELECT 'anon' -- auth.uid()\n $$;`), "");
});

test("a set whose SQL names Supabase's roles or functions keeps the stubs", () => {
  for (const up of [
    `${TABLE}GRANT SELECT ON cron.patient_charts TO authenticated;`,
    `${TABLE}CREATE POLICY own ON cron.patient_charts USING (auth.uid() IS NOT NULL);`,
    `${TABLE}CREATE FUNCTION me() RETURNS uuid LANGUAGE sql AS $$ SELECT auth.uid() $$;`,
    `${TABLE}CREATE FUNCTION me() RETURNS uuid LANGUAGE plpgsql AS $fn$ BEGIN RETURN (SELECT id FROM auth.users LIMIT 1); END $fn$;`,
    `${TABLE}CREATE POLICY b ON storage.objects USING (bucket_id = 'charts');`,
  ]) {
    assert.notEqual(plain(up), "", up);
  }
  assert.notEqual(stubsFor({ kind: "supabase", files: [{ up: TABLE }] }), "");
});
