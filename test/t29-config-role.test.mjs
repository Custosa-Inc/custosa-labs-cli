/* T29 build 2 slice 3 (T29-P1-C592 B): the login the app's connection config names, read from its .env files.
 *
 * Only the user part of a Postgres connection URL (or a DB user key) is kept, and only when it names a login in
 * catalog.roles. The password, host and database name are never kept, logged or sent. Several app URLs that disagree,
 * or no match: nothing is sent, and the hold stays as it is. A migration variable naming the same user no longer
 * erases the app's role (T29 A1 CH-C14-8). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { configRoleFrom, ENV_FILE_NAMES } from "../lib/inspector/configrole.mjs";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { buildFactDocuments, loadRuleset } from "../lib/inspector/factdoc.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { judgePreflight } from "../lib/inspector/catalog.mjs";

const KEY = "k".repeat(64);
const LOGINS = ["ehr_app", "ehr_portal", "postgres"];
const PASSWORD = ["Plant3d", "Passw0rd", "XYZ"].join(""); // planted, built at run time so the secret scan sees no literal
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

test("a migration variable naming the same user keeps the app's role (T29 A1 CH-C14-8)", () => {
  for (const name of ["DIRECT_URL", "SHADOW_DATABASE_URL", "MIGRATION_DATABASE_URL", "DATABASE_URL_UNPOOLED"]) {
    const text = `DATABASE_URL=postgres://ehr_app:${PASSWORD}@${HOST}/${DBNAME}\n${name}=postgres://ehr_app:${PASSWORD}@${HOST}/${DBNAME}\n`;
    assert.deepEqual(read([[".env", text]]), { role_name: "ehr_app", location: ".env:1" }, name);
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

/* The whole sent document: a project whose .env names the app's login with a planted password, host and database,
 * built against a stub catalog whose roles list has that login. config_role is sent; nothing else from the .env is. */

// T29-P2-C827 med 1: a test database's URL, or a .env under a test or container folder, is not the app's config.
const URL_OF = (user) => `postgres://${user}:${PASSWORD}@${HOST}/${DBNAME}`;

test("a .env under a test, e2e, fixture or container folder sends nothing", () => {
  for (const dir of ["e2e", "test", "tests", "spec", "__tests__", "fixtures", "cypress", "playwright", "docker",
    "apps/api/test", "packages/db/e2e"]) {
    assert.equal(read([[`${dir}/.env`, `DATABASE_URL=${URL_OF("postgres")}\n`]]), null, dir);
    assert.equal(read([[`${dir}/.env`, "PGUSER=postgres\n"]]), null, dir);
  }
  // a folder that only starts like one is read as before
  assert.deepEqual(read([["testimonials/.env", `DATABASE_URL=${URL_OF("ehr_app")}\n`]]), { role_name: "ehr_app", location: "testimonials/.env:1" });
});

test("a test or container folder joined to another word, and a CI or TESTDB variable, send nothing (T29-P2-C838 low 1)", () => {
  for (const dir of ["integration-tests", "e2e-tests", "docker-compose", "testdata", "test_data", "Integration.Tests",
    "packages/api/integration-test", "deploy/docker-dev"]) {
    assert.equal(read([[`${dir}/.env`, `DATABASE_URL=${URL_OF("postgres")}\n`]]), null, dir);
  }
  for (const name of ["CI_DATABASE_URL", "TESTDB_URL", "DATABASE_URL_CI"]) {
    assert.equal(read([[".env", `${name}=${URL_OF("postgres")}\n`]]), null, name);
  }
  // names that only hold the letters are read as before
  for (const dir of ["testimonials", "contest-app", "latest", "dockerless"]) {
    assert.deepEqual(read([[`${dir}/.env`, `DATABASE_URL=${URL_OF("ehr_app")}\n`]]), { role_name: "ehr_app", location: `${dir}/.env:1` }, dir);
  }
  for (const name of ["CIRCLE_DATABASE_URL", "DECIMAL_DB_URL", "LATEST_DATABASE_URL"]) {
    assert.deepEqual(read([[".env", `${name}=${URL_OF("ehr_app")}\n`]]), { role_name: "ehr_app", location: ".env:1" }, name);
  }
});

test("camelCase test folders, ci, .devcontainer and .github send nothing; integration alone is an app word (T29-P2-C845)", () => {
  for (const dir of ["integrationTests", "IntegrationTests", "e2eTests", "testData", "apiTests", "ci", "CI",
    ".devcontainer", ".github", "services/ci-runner", "src/IntegrationTests/Api"]) {
    assert.equal(read([[`${dir}/.env`, `DATABASE_URL=${URL_OF("postgres")}\n`]]), null, dir);
  }
  // integration counts only beside a test word: integration-tests above, a running integration service read as the app's
  for (const dir of ["apps/integration-service", "integration", "integrations", "contestApp", "latestBuild", "circleci",
    "myTestimonials", "dockerlessApi"]) {
    assert.deepEqual(read([[`${dir}/.env`, `DATABASE_URL=${URL_OF("ehr_app")}\n`]]), { role_name: "ehr_app", location: `${dir}/.env:1` }, dir);
  }
});

test("a capital run before a test word is split, and github counts only as the .github folder (T29-P2-C849)", () => {
  for (const dir of ["E2ETests", "APITests", "UITests", "src/E2ETests", "E2E", "E2E-Tests", "v2Tests", ".github", "repo/.github/workflows"]) {
    assert.equal(read([[`${dir}/.env`, `DATABASE_URL=${URL_OF("postgres")}\n`]]), null, dir);
  }
  for (const dir of ["github-webhooks", "github-bot", "githubApp", "GitHubSync", "APIServer", "HTMLTestimonials"]) {
    assert.deepEqual(read([[`${dir}/.env`, `DATABASE_URL=${URL_OF("ehr_app")}\n`]]), { role_name: "ehr_app", location: `${dir}/.env:1` }, dir);
  }
});

test("a test database variable is never the app's, and one on the app's user keeps the app's role (T29 A1 CH-C14-8)", () => {
  for (const name of ["TEST_DATABASE_URL", "DATABASE_URL_TEST", "DATABASE_TEST_URL", "E2E_DATABASE_URL", "TESTING_DB_URL"]) {
    assert.equal(read([[".env", `${name}=${URL_OF("postgres")}\n`]]), null, name);
  }
  assert.deepEqual(read([[".env", `DATABASE_URL=${URL_OF("ehr_app")}\nDATABASE_URL_TEST=${URL_OF("postgres")}\n`]]), { role_name: "ehr_app", location: ".env:1" });
  assert.deepEqual(read([[".env", `DATABASE_URL=${URL_OF("ehr_app")}\nTEST_DATABASE_URL=${URL_OF("ehr_app")}\n`]]), { role_name: "ehr_app", location: ".env:1" });
  // a name that only contains the letters is read as before
  assert.deepEqual(read([[".env", `CONTEST_DATABASE_URL=${URL_OF("ehr_app")}\n`]]), { role_name: "ehr_app", location: ".env:1" });
});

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

async function documentFor(files, collectCatalog) {
  const root = temp("cfgrole-repo-");
  for (const [p, t] of Object.entries(files)) {
    mkdirSync(join(root, p, ".."), { recursive: true });
    writeFileSync(join(root, p), t);
  }
  const configDir = temp("cfgrole-cfg-");
  const out = await buildFactDocuments([root], {
    configDir, ruleset: { id: RULESET_ID, rules: RULES, queries: loadRuleset({ bundleDir: "/nonexistent", rulesetId: RULESET_ID }).queries },
    collectCatalog, collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
  });
  const [{ document, problem }] = out.documents;
  return { document, problem, key: readFileSync(join(configDir, "install.key")) };
}

const FILES = {
  "package.json": JSON.stringify({ dependencies: { pg: "8.0.0" } }),
  "src/db.js": "export const db = 1;\n",
  ".env": `NODE_ENV=production\nDATABASE_URL=postgresql://ehr_app:${PASSWORD}@${HOST}:5432/${DBNAME}\n`,
};

test("the sent document carries config_role and never the .env's password, host or database name", async () => {
  const { document, problem } = await documentFor(FILES, catalog([role("ehr_app", { bypass_rls: true }), role("ehr_portal")]));
  assert.equal(problem, null);
  assert.deepEqual(document.catalog.config_role, { role_name: "ehr_app", location: ".env:2" });
  const sent = JSON.stringify(document);
  for (const planted of [PASSWORD, HOST, DBNAME]) assert.ok(!sent.includes(planted), planted);
});

test("no catalog, or a roles list without the user, sends no config_role", async () => {
  const none = await documentFor(FILES, async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }));
  assert.equal(none.document.catalog.config_role, undefined);
  const other = await documentFor(FILES, catalog([role("ehr_portal")]));
  assert.equal(other.document.catalog.config_role, undefined);
  for (const d of [none.document, other.document]) for (const planted of [PASSWORD, HOST, DBNAME]) assert.ok(!JSON.stringify(d).includes(planted));
});
