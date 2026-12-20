/* T29 A1 CH-C14-8: the app's connection role (configrole.mjs).
 * - A URL with no user part and an @ in its query (a password holding @) named nothing, and a ?user= holding @ (an
 *   Azure-style user@server login) named nothing: the user part is read before the host only, and ?user= after it.
 *   A URL a password character broke (an unencoded / ? or # before the @) still names nothing.
 * - The migration words had no word bounds: DIRECTORY_ (DIRECT), ADMINISTRATION (ADMIN) and a compose service
 *   admin-api read as migration variables, so their users were left out of the app's.
 * - A migration or test variable naming the app's own login erased the app's role. It is still the app's login.
 * Reading more variables as the app's can only add app users, and two app users send nothing, so no change here turns
 * an unknown login into a named one that isn't the app's. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { configRoleFrom, connectionUser } from "../lib/inspector/configrole.mjs";

const KEY = "k".repeat(64);
const LOGINS = ["ehr_app", "ehr_portal", "postgres", "app@srv"];
const PASSWORD = ["Plant3d", "Passw0rd", "XYZ"].join("");
const HOST = "db.planted-host.example";
const DBNAME = "planted_database_name";
const sentPath = (_key, p) => p;
const read = (files) => configRoleFrom(files.map(([path, text]) => ({ path, text })), { key: KEY, loginNames: new Set(LOGINS), sentPath, screen: (n) => n });
const at = (role, location = ".env:1") => ({ role_name: role, location });
const url = (user) => `postgres://${user}:${PASSWORD}@${HOST}/${DBNAME}`;

test("CH-C14-8: an @ in the query never hides the ?user= of a URL with no user part", () => {
  assert.equal(connectionUser("DATABASE_URL", `postgres://${HOST}:5432/${DBNAME}?user=ehr_app&password=${PASSWORD}@x`), "ehr_app");
  assert.equal(connectionUser("DATABASE_URL", `postgres://${HOST}/${DBNAME}?password=${PASSWORD}@x&user=ehr_app`), "ehr_app");
  assert.equal(connectionUser("DATABASE_URL", `postgres://[::1]:5432/${DBNAME}?user=ehr_app&password=a@b`), "ehr_app");
  assert.equal(connectionUser("DATABASE_URL", `postgres://${HOST}/${DBNAME}?user=app@srv&password=${PASSWORD}`), "app@srv");
  assert.equal(connectionUser("DATABASE_URL", `postgres://${HOST}/${DBNAME}?user=app%40srv&password=${PASSWORD}`), "app@srv");
  assert.equal(connectionUser("DATABASE_URL", `postgres://ehr_app:${PASSWORD}@${HOST}/${DBNAME}?application_name=a@b`), "ehr_app");
});

test("CH-C14-8: a URL a password broke still names nothing, never a piece of the password", () => {
  for (const v of [`postgres://ehr_app:${PASSWORD}/x@${HOST}/${DBNAME}`, `postgres://ehr_app:${PASSWORD}?x@${HOST}/${DBNAME}`,
    `postgres://ehr_app:${PASSWORD}#x@${HOST}/${DBNAME}`, `postgres://ehr_app:${PASSWORD}/x@${HOST}/${DBNAME}?user=ehr_app`,
    `postgres://ehr_app:${PASSWORD}?user=postgres@${HOST}/${DBNAME}`, `postgres://ehr_app:${PASSWORD}?user=zz&w@${HOST}/${DBNAME}`,
    `postgres://ehr_app:${PASSWORD}/a?user=zz@${HOST}/${DBNAME}`, `postgres://${HOST}/x@y/${DBNAME}?user=ehr_app`,
    `postgres://ehr_app:p@ss?user=zz@${HOST}`, `postgres://ehr_app:p@${HOST}/${DBNAME}?user=a%40b`]) {
    assert.equal(connectionUser("DATABASE_URL", v), null, v);
  }
});

test("CH-C14-8: DIRECTORY_, ADMINISTRATION and a compose admin-api are app variables, not migration ones", () => {
  // read as the app's, they name a second app login, so nothing is sent (before: the app's role, the other left out)
  for (const name of ["DIRECTORY_DATABASE_URL", "ADMINISTRATION_DATABASE_URL", "ROOTS_DATABASE_URL"]) {
    assert.equal(read([[".env", `DATABASE_URL=${url("ehr_app")}\n${name}=${url("postgres")}\n`]]), null, name);
  }
  const compose = `services:\n  web:\n    environment:\n      DATABASE_URL: ${url("ehr_app")}\n  admin-api:\n    environment:\n      DATABASE_URL: ${url("postgres")}\n`;
  assert.equal(read([["compose.yaml", compose]]), null);
  // the migration words as whole words still are migration variables: the other login is left out
  for (const name of ["DIRECT_URL", "SHADOW_DATABASE_URL", "MIGRATION_DATABASE_URL", "DATABASE_URL_UNPOOLED", "DB_ADMIN_URL",
    "ROOT_DATABASE_URL", "SUPERUSER_URL", "PRISMA_MIGRATE_URL", "TEST_DATABASE_URL"]) {
    assert.deepEqual(read([[".env", `DATABASE_URL=${url("ehr_app")}\n${name}=${url("postgres")}\n`]]), at("ehr_app"), name);
  }
});

test("CH-C14-8: a migration or test variable on the app's own login keeps the app's role", () => {
  for (const name of ["DIRECT_URL", "SHADOW_DATABASE_URL", "MIGRATION_DATABASE_URL", "DATABASE_URL_UNPOOLED", "TEST_DATABASE_URL"]) {
    assert.deepEqual(read([[".env", `DATABASE_URL=${url("ehr_app")}\n${name}=${url("ehr_app")}\n`]]), at("ehr_app"), name);
  }
  const compose = `services:\n  app:\n    environment:\n      DATABASE_URL: ${url("ehr_app")}\n  migrate:\n    environment:\n      DATABASE_URL: ${url("ehr_app")}\n`;
  assert.deepEqual(read([["compose.yaml", compose]]), at("ehr_app", "compose.yaml:4"));
  // a migration variable alone still names nothing
  assert.equal(read([[".env", `DIRECT_URL=${url("ehr_app")}\n`]]), null);
});
