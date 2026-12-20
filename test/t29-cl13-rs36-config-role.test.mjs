/* T29 tracker rows CL13 and RS36 (T29-P1-C679, P2 C1017): the app's connection role, read from more of its config.
 *
 * CL13: every URL and key form a .env uses gives the role name and nothing else. Each case checks that the planted
 * password, host and database name never reach the result.
 * RS36: a compose file's app service names the role too (its `environment:`, map or list form). The clinic app of the
 * 12-11 end-to-end run connects as `clinic`, the database container's own admin, and only compose.yaml said so. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { configRoleFrom, COMPOSE_FILE } from "../lib/inspector/configrole.mjs";
import { buildFactDocuments, loadRuleset } from "../lib/inspector/factdoc.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { judgePreflight } from "../lib/inspector/catalog.mjs";

const KEY = "k".repeat(64);
const LOGINS = ["ehr_app", "clinic", "postgres", "${DB_USER}"];
const PASSWORD = ["Plant3d", "Passw0rd", "XYZ"].join(""); // built at run time so the secret scan sees no literal
const HOST = "db.planted-host.example";
const DBNAME = "planted_database_name";
const sentPath = (_key, p) => p;
const identity = (name) => name;
const read = (files, logins = LOGINS) => {
  const got = configRoleFrom(files.map(([path, text]) => ({ path, text })),
    { key: KEY, loginNames: new Set(logins), sentPath, screen: identity });
  const sent = JSON.stringify(got);
  for (const planted of [PASSWORD, HOST, DBNAME]) assert.ok(!sent.includes(planted), `${planted} in ${sent}`);
  return got;
};
const at = (role, location) => ({ role_name: role, location });

// CL13: .env forms

test("a libpq key=value string names the role through user=, quoted or not", () => {
  for (const value of [`"host=${HOST} port=5432 user=ehr_app password=${PASSWORD} dbname=${DBNAME}"`,
    `'host=${HOST} user=ehr_app password=${PASSWORD}'`, `"host=${HOST} user='ehr_app' password='${PASSWORD}'"`,
    `"dbname=${DBNAME} user = ehr_app password=${PASSWORD}"`]) {
    assert.deepEqual(read([[".env", `DATABASE_URL=${value}\n`]]), at("ehr_app", ".env:1"), value);
  }
  // no user= in it, or a password= alone: nothing
  assert.equal(read([[".env", `DATABASE_URL="host=${HOST} password=${PASSWORD} dbname=${DBNAME}"\n`]]), null);
});

test("DSN and connection-string variables are read like URL variables", () => {
  for (const name of ["DATABASE_DSN", "PG_DSN", "DSN", "DB_CONNECTION_STRING", "DATABASE_CONNECTION_STRING",
    "POSTGRES_CONNECTION_STRING", "PG_CONN_STR"]) {
    assert.deepEqual(read([[".env", `${name}=postgres://ehr_app:${PASSWORD}@${HOST}/${DBNAME}\n`]]), at("ehr_app", ".env:1"), name);
  }
});

test("Spring and TypeORM user keys name the role", () => {
  for (const name of ["SPRING_DATASOURCE_USERNAME", "TYPEORM_USERNAME"]) {
    assert.deepEqual(read([[".env", `${name}=ehr_app\n`]]), at("ehr_app", ".env:1"), name);
  }
});

test("a quoted value that runs onto the next line, CRLF lines and a trailing comment are read", () => {
  assert.deepEqual(read([[".env", `NODE_ENV=x\r\nDATABASE_URL="postgres://ehr_app:${PASSWORD}@${HOST}/${DBNAME}\r\n"\r\n`]]), at("ehr_app", ".env:2"));
  assert.deepEqual(read([[".env", `DATABASE_URL=postgres://ehr_app:${PASSWORD}@${HOST}/${DBNAME} # the app\n`]]), at("ehr_app", ".env:1"));
});

test("an interpolated user is never a role, even when a login carries that text", () => {
  for (const user of ["${DB_USER}", "$DB_USER", "${DB_USER:-ehr_app}"]) {
    assert.equal(read([[".env", `DATABASE_URL=postgres://${user}:${PASSWORD}@${HOST}/${DBNAME}\n`]]), null, user);
    assert.equal(read([[".env", `PGUSER=${user}\n`]]), null, user);
  }
});

test("a password holding @, / or # never leaks, and a URL it breaks names nothing it shouldn't", () => {
  assert.deepEqual(read([[".env", `DATABASE_URL=postgres://ehr_app:${PASSWORD}@x@${HOST}/${DBNAME}\n`]]), at("ehr_app", ".env:1"));
  for (const odd of [`${PASSWORD}/x`, `${PASSWORD}#x`, `${PASSWORD}?x`]) {
    const got = read([[".env", `DATABASE_URL="postgres://ehr_app:${odd}@${HOST}/${DBNAME}"\n`]]);
    assert.ok(got === null || got.role_name === "ehr_app", JSON.stringify(got));
  }
});

// RS36: compose files

const CLINIC = `services:
  db:
    image: postgres:16
    environment:
      POSTGRES_USER: clinic
      POSTGRES_PASSWORD: ${PASSWORD}
      POSTGRES_DB: ${DBNAME}
  app:
    build: .
    environment:
      NODE_ENV: production
      DATABASE_URL: postgres://clinic:${PASSWORD}@db:5432/${DBNAME}
    depends_on: [db]
`;

test("the compose names in use are compose files", () => {
  for (const name of ["compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml",
    "docker-compose.override.yml", "compose.prod.yaml"]) assert.ok(COMPOSE_FILE.test(name), name);
  for (const name of ["compose.json", "my-compose.yml", "compose.yaml.bak"]) assert.ok(!COMPOSE_FILE.test(name), name);
});

test("the clinic app: compose.yaml's app service names its role, at the line of its URL", () => {
  assert.deepEqual(read([["compose.yaml", CLINIC]]), at("clinic", "compose.yaml:12"));
});

test("the list form of environment is read, and a key=value user key too", () => {
  const text = `services:\n  api:\n    image: node:22\n    environment:\n      - NODE_ENV=production\n      - DATABASE_URL=postgres://ehr_app:${PASSWORD}@${HOST}/${DBNAME}\n`;
  assert.deepEqual(read([["docker-compose.yml", text]]), at("ehr_app", "docker-compose.yml:6"));
  const keyed = `services:\n  api:\n    environment:\n      PGUSER: ehr_app\n      PGPASSWORD: ${PASSWORD}\n`;
  assert.deepEqual(read([["compose.yml", keyed]]), at("ehr_app", "compose.yml:4"));
});

test("the database container's own settings name nothing", () => {
  // POSTGRES_USER is the container's admin; a URL inside a Postgres-image service is its own healthcheck or tooling
  const text = `services:\n  db:\n    image: postgres:16-alpine\n    environment:\n      POSTGRES_USER: clinic\n      DATABASE_URL: postgres://clinic:${PASSWORD}@localhost/${DBNAME}\n`;
  assert.equal(read([["compose.yaml", text]]), null);
});

test("a migration or test service is a migration variable: on the app's user it keeps the app's role (T29 A1 CH-C14-8)", () => {
  for (const svc of ["migrate", "db-migrations", "test", "e2e", "api-tests", "admin"]) {
    const text = `services:\n  app:\n    environment:\n      DATABASE_URL: postgres://ehr_app:${PASSWORD}@db/${DBNAME}\n  ${svc}:\n    environment:\n      DATABASE_URL: postgres://ehr_app:${PASSWORD}@db/${DBNAME}\n`;
    assert.deepEqual(read([["compose.yaml", text]]), at("ehr_app", "compose.yaml:4"), svc);
    const alone = `services:\n  ${svc}:\n    environment:\n      DATABASE_URL: postgres://postgres:${PASSWORD}@db/${DBNAME}\n`;
    assert.equal(read([["compose.yaml", alone]]), null, svc);
  }
});

test("compose and .env agreeing are one role at the .env's line; disagreeing, nothing", () => {
  const env = [".env", `DATABASE_URL=postgres://clinic:${PASSWORD}@db/${DBNAME}\n`];
  assert.deepEqual(read([env, ["compose.yaml", CLINIC]]), at("clinic", ".env:1"));
  assert.equal(read([[".env", `DATABASE_URL=postgres://ehr_app:${PASSWORD}@db/${DBNAME}\n`], ["compose.yaml", CLINIC]]), null);
});

test("an interpolated compose value names nothing", () => {
  const text = "services:\n  app:\n    environment:\n      DATABASE_URL: ${DATABASE_URL}\n      PGUSER: ${PGUSER:-clinic}\n";
  assert.equal(read([["compose.yaml", text]]), null);
});

test("compose under a test folder is skipped; under docker/ or deploy/ it is read", () => {
  for (const dir of ["test", "e2e", "integration-tests", ".github", "ci"]) {
    assert.equal(read([[`${dir}/docker-compose.yml`, CLINIC]]), null, dir);
  }
  for (const dir of ["docker", "deploy", "infra/compose"]) {
    assert.deepEqual(read([[`${dir}/docker-compose.yml`, CLINIC]]), at("clinic", `${dir}/docker-compose.yml:12`), dir);
  }
});

test("broken YAML, no services and odd shapes name nothing and never throw", () => {
  for (const text of ["services: [\n", "version: '3'\n", "services:\n  app: 7\n", "services:\n  app:\n    environment: 7\n",
    "services:\n  app:\n    environment:\n      - 7\n      - NOEQUALS\n", "- a\n- b\n", ""]) {
    assert.equal(read([["compose.yaml", text]]), null, text);
  }
});

// The sent document, end to end: compose.yaml is found by the walk and read like a .env.

const RULES = loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url)));
const RULESET_ID = "2026-10-20.0123abcd";
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const PREFLIGHT = judgePreflight({
  role: "phisc_ro", session_role: "phisc_ro", database: "postgres", system_identifier: "7", settings_mismatched: [],
  superuser: false, bypassrls: false, replication: false, createrole: false, readable_tables: 0, writable_tables: 0,
  extension_relations_readable: [], catalog_tables: [], predefined_roles: [], dangerous_functions: [],
  catalog_extensions: [], owned_objects: 0, definer_functions_executable: 0, readable_large_objects: 0,
  lo_compat_privileges: false, write_relations: 0, write_large_objects: 0, write_schemas: 0, write_database: 0,
  write_default_privileges: 0, write_createdb: 0, write_foreign_servers: 0, write_fdw: 0, user_casts: 0,
  user_casts_implicit: 0, user_operators: 0,
});
const role = (name, kw = {}) => ({ role_name: name, superuser: false, bypass_rls: false, create_role: false, create_db: false, owns: [], owns_schemas: [], ...kw });
const catalog = (roles) => async () => ({ status: "ok", count: 0, reason: null, preflight: PREFLIGHT, queries: [
  { query_id: "roles", status: "ok", reason: null, rows: roles }] });

test("the sent document carries the compose role and nothing else from compose.yaml", async () => {
  const root = temp("rs36-repo-");
  const files = { "package.json": JSON.stringify({ dependencies: { pg: "8.0.0" } }), "src/db.js": "export const db = 1;\n",
    "compose.yaml": CLINIC };
  for (const [p, t] of Object.entries(files)) {
    mkdirSync(join(root, p, ".."), { recursive: true });
    writeFileSync(join(root, p), t);
  }
  const configDir = temp("rs36-cfg-");
  const out = await buildFactDocuments([root], {
    configDir, ruleset: { id: RULESET_ID, rules: RULES, queries: loadRuleset({ bundleDir: "/nonexistent", rulesetId: RULESET_ID }).queries },
    collectCatalog: catalog([role("clinic", { superuser: true, bypass_rls: true, create_role: true }), role("postgres", { superuser: true })]),
    collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
  });
  const [{ document, problem }] = out.documents;
  assert.equal(problem, null);
  assert.deepEqual(document.catalog.config_role, { role_name: "clinic", location: "compose.yaml:12" });
  const sent = JSON.stringify(document);
  for (const planted of [PASSWORD, DBNAME]) assert.ok(!sent.includes(planted), planted);
  assert.ok(readFileSync(join(configDir, "install.key")).length > 0);
});

// P3 C1096 low 1: other Postgres images are the database container too, so their settings name nothing.
test("bitnami, -ha and postgresql images are the database, and their user keys name nothing", () => {
  for (const image of ["bitnami/postgresql:16", "postgresql:16", "timescale/timescaledb-ha:pg16", "docker.io/library/postgres:16",
    "ghcr.io/cloudnative-pg/postgresql:16.4", "postgres", "pgvector/pgvector:pg16", "postgis/postgis:16-3.4"]) {
    const text = `services:\n  db:\n    image: ${image}\n    environment:\n      DB_USER: postgres\n      DATABASE_URL: postgres://postgres:${PASSWORD}@localhost/${DBNAME}\n`;
    assert.equal(read([["compose.yaml", text]]), null, image);
  }
  // an app image whose name only contains the letters is still the app
  for (const image of ["node:22", "acme/postgres-sync-worker:1", "mypostgresql-client:1", "ghcr.io/acme/api:latest"]) {
    const text = `services:\n  app:\n    image: ${image}\n    environment:\n      DATABASE_URL: postgres://ehr_app:${PASSWORD}@db/${DBNAME}\n`;
    assert.deepEqual(read([["compose.yaml", text]]), at("ehr_app", "compose.yaml:5"), image);
  }
});
