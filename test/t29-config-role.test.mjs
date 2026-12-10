/* T29 build 2 slice 3 (T29-P1-C592 B): the login the app's connection config names, read from its .env files.
 *
 * Only the user part of a Postgres connection URL (or a DB user key) is kept, and only when it names a login in
 * catalog.roles. The password, host and database name are never kept, logged or sent. Several app URLs that disagree,
 * a migration variable naming the same user, or no match: nothing is sent, and the hold stays as it is. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { configRoleFrom, ENV_FILE_NAMES } from "../lib/inspector/configrole.mjs";

const KEY = "k".repeat(64);
const LOGINS = ["ehr_app", "ehr_portal", "postgres"];
const PASSWORD = "Plant3dPassw0rdXYZ";
const HOST = "db.planted-host.example";
const DBNAME = "planted_database_name";
const sentPath = (_key, p) => p;
const read = (files, logins = LOGINS) => configRoleFrom(files.map(([path, text]) => ({ path, text })), { key: KEY, loginNames: new Set(logins), sentPath });

test("the user of the app's DATABASE_URL is kept with its file and line, never the password, host or database", () => {
  const text = `# the app\nNODE_ENV=development\nDATABASE_URL="postgresql://ehr_app:${PASSWORD}@${HOST}:5432/${DBNAME}?sslmode=require"\n`;
  const got = read([[".env", text]]);
  assert.deepEqual(got, { role_name: "ehr_app", location: ".env:3" });
  const sent = JSON.stringify(got);
  for (const planted of [PASSWORD, HOST, DBNAME, "5432", "sslmode"]) assert.ok(!sent.includes(planted), planted);
});

test("export, single quotes, postgres:// and a percent-encoded user are read", () => {
  assert.deepEqual(read([[".env", `export DATABASE_URL='postgres://ehr%5Fapp:${PASSWORD}@${HOST}/${DBNAME}'\n`]]), { role_name: "ehr_app", location: ".env:1" });
});

test("a DB user key names the role; POSTGRES_USER (the container's admin) does not", () => {
  assert.deepEqual(read([[".env", `PGUSER=ehr_app\nPGPASSWORD=${PASSWORD}\n`]]), { role_name: "ehr_app", location: ".env:1" });
  assert.equal(read([[".env", `POSTGRES_USER=ehr_app\nPOSTGRES_PASSWORD=${PASSWORD}\n`]]), null);
});

test("a migration variable naming the same user sends nothing", () => {
  for (const name of ["DIRECT_URL", "SHADOW_DATABASE_URL", "MIGRATION_DATABASE_URL", "DATABASE_URL_UNPOOLED"]) {
    const text = `DATABASE_URL=postgres://ehr_app:${PASSWORD}@${HOST}/${DBNAME}\n${name}=postgres://ehr_app:${PASSWORD}@${HOST}/${DBNAME}\n`;
    assert.equal(read([[".env", text]]), null, name);
  }
});

test("a migration variable alone names nothing; one on another user leaves the app's", () => {
  assert.equal(read([[".env", `DIRECT_URL=postgres://ehr_app:${PASSWORD}@${HOST}/${DBNAME}\n`]]), null);
  const text = `DATABASE_URL=postgres://ehr_app:${PASSWORD}@${HOST}/${DBNAME}\nDIRECT_URL=postgres://postgres:${PASSWORD}@${HOST}/${DBNAME}\n`;
  assert.deepEqual(read([[".env", text]]), { role_name: "ehr_app", location: ".env:1" });
});

test("app URLs that disagree send nothing, in one file or across files", () => {
  assert.equal(read([[".env", `DATABASE_URL=postgres://ehr_app:x@h/d\nPOSTGRES_URL=postgres://ehr_portal:x@h/d\n`]]), null);
  assert.equal(read([[".env", "DATABASE_URL=postgres://ehr_app:x@h/d\n"], [".env.production", "DATABASE_URL=postgres://ehr_portal:x@h/d\n"]]), null);
});

test("the same user in several app URLs is one role, at its first line", () => {
  const got = read([[".env", "DATABASE_URL=postgres://ehr_app:x@h/d\n"], ["api/.env.local", "POSTGRES_URL=postgres://ehr_app:y@h/d\n"]]);
  assert.deepEqual(got, { role_name: "ehr_app", location: ".env:1" });
});

test("a user that is not a login in catalog.roles sends nothing", () => {
  assert.equal(read([[".env", "DATABASE_URL=postgres://someone_else:x@h/d\n"]]), null);
  assert.equal(read([[".env", "DATABASE_URL=postgres://ehr_app:x@h/d\n"]], []), null);
});

test("no URL user, other schemes, comments and example files send nothing", () => {
  assert.equal(read([[".env", "DATABASE_URL=postgres://h:5432/d\n"]]), null);
  assert.equal(read([[".env", "DATABASE_URL=mysql://ehr_app:x@h/d\n"]]), null);
  assert.equal(read([[".env", "# DATABASE_URL=postgres://ehr_app:x@h/d\n"]]), null);
  assert.equal(read([[".env.example", "DATABASE_URL=postgres://ehr_app:x@h/d\n"]]), null);
  assert.ok(!ENV_FILE_NAMES.has(".env.example") && ENV_FILE_NAMES.has(".env"));
});

test("a role name the screen would hash is matched and sent in its sent form", () => {
  // a role whose name holds a value shape is sent hashed in catalog.roles; the config role must match that form
  const odd = "jane.doe@example.com";
  const got = configRoleFrom([{ path: ".env", text: `DATABASE_URL=postgres://${encodeURIComponent(odd)}:x@h/d\n` }],
    { key: KEY, loginNames: new Set(["placeholder"]), sentPath, screen: () => "u_hashed" });
  assert.equal(got, null);
  const hit = configRoleFrom([{ path: ".env", text: `DATABASE_URL=postgres://${encodeURIComponent(odd)}:x@h/d\n` }],
    { key: KEY, loginNames: new Set(["u_hashed"]), sentPath, screen: () => "u_hashed" });
  assert.deepEqual(hit, { role_name: "u_hashed", location: ".env:1" });
  assert.ok(!JSON.stringify(hit).includes("jane"));
});
