/* T29 tracker CL13 (T29-P1-C779): the .env connection-role read is the CLI's first read of a credentials file.
 *
 * connectionUser(name, value) is the one parser: it returns the role name a variable names, or null, and nothing else.
 * Every URL and key form is checked, and for each one the planted password, host and database name are absent from the
 * result, from any error, and from anything written to the console or stderr. Forms read here as libpq and node-postgres
 * read them: a URL's ?user= wins over its user part, jdbc: URLs name the user in the query, backtick quotes, a quoted
 * value running over several lines (whose inner lines are not keys), a lone CR as a line end, and a quoted role name
 * with a space in it. */
import { test } from "node:test";
import assert from "node:assert/strict";
import * as CR from "../lib/inspector/configrole.mjs";

const PASSWORD = ["Plant3d", "Passw0rd", "XYZ"].join(""); // built at run time so the secret scan sees no literal
const HOST = "db.planted-host.example";
const DBNAME = "planted_database_name";
const PLANTED = [PASSWORD, HOST, DBNAME];
const LOGINS = ["ehr_app", "EhrApp", "ehr app", "postgres"];
const sentPath = (_key, p) => p;
const identity = (name) => name;

/* Run fn with every console method and stdout/stderr write captured; return [result, error, written text]. */
function quietly(fn) {
  const saved = {};
  let written = "";
  const grab = (...args) => { written += args.map(String).join(" "); return true; };
  for (const k of ["log", "info", "warn", "error", "debug", "trace"]) { saved[k] = console[k]; console[k] = grab; }
  const out = process.stdout.write, err = process.stderr.write;
  process.stdout.write = grab; process.stderr.write = grab;
  try {
    try { return [fn(), null, written]; } catch (e) { return [undefined, e, written]; }
  } finally {
    for (const k of Object.keys(saved)) console[k] = saved[k];
    process.stdout.write = out; process.stderr.write = err;
  }
}
const noPlanted = (label, result, error, written) => {
  const all = JSON.stringify(result ?? null) + (error ? `${error.message}\n${error.stack}` : "") + written;
  for (const p of PLANTED) assert.ok(!all.includes(p), `${label}: planted value in ${all}`);
  assert.equal(error, null, `${label}: threw`);
  assert.equal(written, "", `${label}: wrote to the console`);
};
const read = (text, label = text) => {
  const [got, error, written] = quietly(() => CR.configRoleFrom([{ path: ".env", text }],
    { key: "k", loginNames: new Set(LOGINS), sentPath, screen: identity }));
  noPlanted(label, got, error, written);
  return got;
};
const user = (name, value) => {
  assert.equal(typeof CR.connectionUser, "function", "connectionUser is exported");
  const [got, error, written] = quietly(() => CR.connectionUser(name, value));
  noPlanted(`${name}=${value}`, got, error, written);
  assert.ok(got === null || typeof got === "string", "a string or null, never an object");
  return got;
};
const at = (role, line = 1) => ({ role_name: role, location: `.env:${line}` });
const fill = (s) => s.replaceAll("{P}", PASSWORD).replaceAll("{H}", HOST).replaceAll("{D}", DBNAME);

// The pure parser: one variable in, the role name or null out.

test("connectionUser gives the user of every URL form and nothing else", () => {
  const cases = [
    ["DATABASE_URL", "postgres://ehr_app:{P}@{H}:5432/{D}", "ehr_app"],
    ["DATABASE_URL", "postgresql://ehr_app:{P}@{H}/{D}?sslmode=require", "ehr_app"],
    ["DATABASE_URL", "POSTGRES://ehr_app:{P}@{H}/{D}", "ehr_app"],
    ["DATABASE_URL", "postgres://ehr%5Fapp:{P}@{H}/{D}", "ehr_app"],
    ["DATABASE_URL", "postgres://ehr_app:{P}%40%3A%2F%23@{H}/{D}", "ehr_app"],
    ["DATABASE_URL", "postgres://ehr_app:{P}@x@{H}/{D}", "ehr_app"],
    ["DATABASE_URL", "postgres://ehr_app:{P}:x@{H}/{D}", "ehr_app"],
    ["DATABASE_URL", "postgres://ehr_app@{H}/{D}", "ehr_app"],
    ["DATABASE_URL", "postgres://ehr_app:{P}@{H}:5432,h2:5433/{D}", "ehr_app"],
    ["DATABASE_URL", "postgres://ehr_app:{P}@[::1]:5432/{D}", "ehr_app"],
    ["DATABASE_URL", "postgres://{H}:5432/{D}?user=ehr_app&password={P}", "ehr_app"],
    ["DATABASE_URL", "postgres://{H}/{D}?password={P}&user=ehr_app&sslmode=require", "ehr_app"],
    ["DATABASE_URL", "postgres://{H}/{D}?user=ehr%5Fapp&password={P}", "ehr_app"],
    ["DATABASE_URL", "postgresql:///{D}?host=/var/run/postgresql&user=ehr_app&password={P}", "ehr_app"],
    ["DATABASE_URL", "postgres://ehr_app:{P}@{H}/{D}?user=ehr_app", "ehr_app"],
    // libpq and node-postgres: the query's user wins over the user part
    ["DATABASE_URL", "postgres://postgres:{P}@{H}/{D}?user=ehr_app", "ehr_app"],
    ["SPRING_DATASOURCE_URL", "jdbc:postgresql://{H}:5432/{D}?user=ehr_app&password={P}", "ehr_app"],
    ["DATABASE_URL", "host={H} user=ehr_app password={P} dbname={D}", "ehr_app"],
    ["DATABASE_DSN", "host={H}\nuser=ehr_app\npassword={P}", "ehr_app"],
    ["DATABASE_URL", "host={H} user='ehr app' password='{P} x' dbname={D}", "ehr app"],
    ["DATABASE_URL", "postgres://ehr%20app:{P}@{H}/{D}", "ehr app"],
    ["DATABASE_URL", "postgres://ehr_app:{P}@{H}/{D}#?user=postgres", "ehr_app"], // a #fragment is no part of it
    ["PGUSER", "a".repeat(63), "a".repeat(63)],
  ];
  for (const [name, value, want] of cases) assert.equal(user(name, fill(value)), want, `${name}=${value}`);
});

test("connectionUser reads PG* and user keys, and never a password, host or database key", () => {
  for (const name of ["PGUSER", "PG_USER", "DB_USER", "DATABASE_USERNAME", "SPRING_DATASOURCE_USERNAME"]) {
    assert.equal(user(name, "ehr_app"), "ehr_app", name);
  }
  assert.equal(user("PGUSER", "EhrApp"), "EhrApp"); // a role name is case-sensitive in a connection
  for (const name of ["PGPASSWORD", "PGHOST", "PGDATABASE", "PGPASSFILE", "PGSERVICE", "DB_PASSWORD", "PG_PASSWORD",
    "POSTGRES_PASSWORD", "POSTGRES_USER", "DATABASE_PASSWORD"]) {
    assert.equal(user(name, PASSWORD), null, name);
  }
});

test("connectionUser gives null for broken or foreign values, and never echoes them", () => {
  for (const value of ["postgres://{H}/{D}", "postgres://:{P}@{H}/{D}", "postgres://ehr_app:{P}/x@{H}/{D}",
    "postgres://ehr_app:{P}#x@{H}/{D}", "postgres://ehr_app:{P}?x@{H}/{D}", "postgres://ehr_app:{P}/x@{H}/{D}?user=ehr_app",
    "postgres://ehr%ZZapp:{P}@{H}/{D}", "postgres://{H}/{D}?user=%ZZ&password={P}", "postgres://${DB_USER}:{P}@{H}/{D}",
    "postgres://{H}/{D}?user=$DB_USER&password={P}", "mysql://ehr_app:{P}@{H}/{D}", "postgres://{P}",
    "host={H} password={P} dbname={D}", "postgres://ehr_app:{P}?user=postgres@{H}/{D}",
    "postgres://ehr_app:{P}#user=postgres@{H}/{D}", `postgres://ehr_app\u0000:{P}@{H}/{D}`, `postgres://${"a".repeat(200_000)}:{P}@{H}/{D}`,
    "", "   "]) {
    assert.equal(user("DATABASE_URL", fill(value)), null, value.slice(0, 80));
  }
  assert.equal(user("PGUSER", "a".repeat(64)), null); // Postgres keeps 63 bytes of a name
  for (const odd of [undefined, null, 7, {}, ["postgres://ehr_app:x@h/d"]]) assert.equal(user("DATABASE_URL", odd), null);
});

// The .env reader around it.

test("backtick quotes, a lone CR line end and a quoted role name with a space are read", () => {
  assert.deepEqual(read(fill("DATABASE_URL=`postgres://ehr_app:{P}@{H}/{D}`\n")), at("ehr_app"));
  assert.deepEqual(read(fill("A=1\rDATABASE_URL=postgres://ehr_app:{P}@{H}/{D}\r")), at("ehr_app", 2));
  assert.deepEqual(read(fill('PGUSER="ehr app"\nPGPASSWORD="{P}"\n')), at("ehr app"));
  assert.deepEqual(read(fill('DATABASE_URL=" postgres://ehr_app:{P}@{H}/{D} "\n')), at("ehr_app"));
});

test("a URL's ?user= names the role, and wins over the user part as libpq reads it", () => {
  assert.deepEqual(read(fill("DATABASE_URL=postgres://{H}:5432/{D}?user=ehr_app&password={P}\n")), at("ehr_app"));
  assert.deepEqual(read(fill("DATABASE_URL=postgres://postgres:{P}@{H}/{D}?user=ehr_app\n")), at("ehr_app"));
  assert.deepEqual(read(fill("SPRING_DATASOURCE_URL=jdbc:postgresql://{H}/{D}?user=ehr_app&password={P}\n")), at("ehr_app"));
});

test("a quoted value over several lines is one value at its key's line, and its inner lines are not keys", () => {
  assert.deepEqual(read(fill('A=1\nDATABASE_DSN="host={H}\nuser=ehr_app\npassword={P}"\nB=2\n')), at("ehr_app", 2));
  assert.deepEqual(read(fill("DATABASE_DSN='host={H}\r\n  user=ehr_app password={P}'\r\n")), at("ehr_app"));
  // an inner line that looks like a key belongs to the value: it is not a second user
  assert.deepEqual(read(fill('DATABASE_URL=postgres://ehr_app:{P}@{H}/{D}\nNOTES="x\nDB_USER=postgres\n"\n')), at("ehr_app"));
  // a quote never closed is that line's value only, and the lines after it are read as before
  assert.deepEqual(read(fill('NOTES="x\nDATABASE_URL=postgres://ehr_app:{P}@{H}/{D}\n')), at("ehr_app", 2));
});

test("PG* variables: PGUSER names the role; PGPASSWORD, PGHOST and PGDATABASE never reach the result", () => {
  assert.deepEqual(read(fill("PGHOST={H}\nPGDATABASE={D}\nPGUSER=ehr_app\nPGPASSWORD={P}\n")), at("ehr_app", 3));
  assert.deepEqual(read(fill("export PGUSER='ehr_app' # role\nexport PGPASSWORD='{P}'\n")), at("ehr_app"));
  assert.equal(read(fill("PGPASSWORD={P}\nPGHOST={H}\nPGDATABASE={D}\n")), null);
  assert.deepEqual(read(fill("PG_USER=ehr_app\nPG_PASSWORD={P}\n")), at("ehr_app"));
});

test("every connection-variable name the reader knows, in every quoting, keeps only the role", () => {
  const names = ["DATABASE_URL", "SUPABASE_DB_URL", "POSTGRES_URL", "POSTGRES_PRISMA_URL", "POSTGRES_URL_NON_POOLING",
    "DATABASE_PRIVATE_URL", "PG_URI", "DB_URL", "PG_CONNECTION_STRING", "DATABASE_CONN_STR", "DATABASE_DSN", "database_url"];
  const url = fill("postgres://ehr_app:{P}@{H}:5432/{D}?sslmode=require");
  let n = 0;
  for (const name of names) {
    for (const v of [url, `"${url}"`, `'${url}'`, `\`${url}\``, `${url} # app`, `"${url}" # app`]) {
      for (const [prefix, eol] of [["", "\n"], ["export ", "\n"], ["  ", "\r\n"], ["", "\r"]]) {
        assert.deepEqual(read(`# app\n${prefix}${name}=${v}${eol}`), at("ehr_app", 2), `${prefix}${name}=${v}`);
        n += 1;
      }
    }
  }
  assert.equal(n, names.length * 24);
});

// T29-P3-C1250: a libpq key=value string is read as libpq reads it, and the URL forms P3 named.

test("a libpq string's user is the key user only, never a user= inside another key's quoted or escaped value", () => {
  const cases = [
    ["host=h password='x user=evil' dbname=d", null], // med: a piece of the password
    ["host=h password=a\\ user=evil dbname=d", null], // med: libpq reads a backslash in an unquoted value as an escape
    ["host=h application_name='x user=evil' user=app", "app"], // med: the role is app
    ["host=h user='a\\'b'", "a'b"], // low 4: \' inside a quoted value
    ["host=h user='a\\\\' password=x", "a\\"], // \\ inside a quoted value
    ["host=h user = app password=x", "app"], // spaces around = as libpq allows
    ["host=h user=a\\ b password=x", "a b"], // an escaped space in an unquoted value
    ["host=h user=first user=app", "app"], // libpq keeps the last
    ["host=h password='x user=evil", null], // an unclosed quote is malformed
    ["host=h user=app password", null], // a key with no = is malformed
    ["host=h user=app ='x'", null], // an = with no key is malformed
  ];
  for (const [value, want] of cases) assert.equal(user("DATABASE_URL", value), want, value);
  assert.deepEqual(read("DATABASE_URL=\"host=h password='x user=ehr_app' user=EhrApp\"\n"), at("EhrApp"));
  assert.equal(read("DATABASE_URL=\"host=h password='x user=ehr_app' dbname=d\"\n"), null);
});

test("a ?user= holding @ or / is no role; SQLAlchemy postgresql+driver URLs are read", () => {
  // T29 A1 CH-C14-8: after a user part only; in a URL with no user part, user@server is a role (t29-a1-config-role)
  for (const value of ["postgres://app:p@ss?user=leak@host/db", "postgres://h/d?user=a/b", "postgres://app@h/d?user=a@b"]) {
    assert.equal(user("DATABASE_URL", value), null, value);
  }
  for (const scheme of ["postgresql+asyncpg", "postgresql+psycopg2", "postgresql+psycopg", "postgres+pg8000"]) {
    assert.equal(user("DATABASE_URL", fill(`${scheme}://ehr_app:{P}@{H}/{D}`)), "ehr_app", scheme);
  }
  assert.equal(user("DATABASE_URL", fill("postgresql+://ehr_app:{P}@{H}/{D}")), null);
});

test("a role with a Unicode line or format control is no role", () => {
  for (const c of ["\u0085", " ", " ", "​", "﻿", "‮"]) {
    assert.equal(user("PGUSER", `ehr${c}app`), null, `U+${c.codePointAt(0).toString(16)}`);
    assert.equal(user("DATABASE_URL", fill(`postgres://ehr${c}app:{P}@{H}/{D}`)), null);
  }
});

// T29-P3-C1268: libpq splits a key=value string only on ASCII space, \t, \n, \v, \f and \r, never on a Unicode space.

test("a Unicode space inside a libpq value never ends it, so a user= after it is no role", () => {
  for (const c of ["\u00A0", "\u3000", "\uFEFF", "\u2028", "\u2029", "\u2003", "\u0085"]) {
    const tag = `U+${c.codePointAt(0).toString(16)}`;
    assert.equal(user("DATABASE_URL", `host=h password=x${c}user=evil dbname=d`), null, tag);
    assert.equal(user("DATABASE_URL", `host=h user=app password=x${c}user=evil`), "app", tag);
    assert.equal(user("DATABASE_URL", `${c}user=evil host=h`), null, `${tag} before the first key`);
    assert.equal(read(`DATABASE_URL="host=h password=x${c}user=ehr_app dbname=d"\n`), null, `${tag} in .env`);
  }
});

test("each ASCII space libpq splits on still ends a value", () => {
  for (const c of [" ", "\t", "\n", "\v", "\f", "\r"]) {
    const tag = `0x${c.charCodeAt(0).toString(16)}`;
    assert.equal(user("DATABASE_URL", `host=h${c}user=app${c}password=x`), "app", tag);
    assert.equal(user("DATABASE_URL", `host=h password=x${c}user=app`), "app", tag);
  }
});

test("C1268 low 1: a user value holding = is no role", () => {
  assert.equal(user("DATABASE_URL", "host=h user= password=x"), null);
  assert.equal(user("DATABASE_URL", "host=h user='a=b' password=x"), null);
});

test("C1268 low 2: a percent-encoded user key in a URL query is read as libpq decodes it", () => {
  assert.equal(user("DATABASE_URL", "postgres://h/d?%75ser=enc"), "enc");
  assert.equal(user("DATABASE_URL", "postgres://app@h/d?%75%73%65%72=enc"), "enc");
  assert.equal(user("DATABASE_URL", "postgres://app@h/d?%75ser=a%40b"), null);
  assert.equal(user("DATABASE_URL", "postgres://app@h/d?usr=x"), "app");
});

// Tracker CL13a (T29-P3-C1275 low 1): Postgres keeps an edge space in a quoted role, so 'admin ' is not the role admin.
test("a role with a space at its edge names nothing, never the role without the space", () => {
  for (const value of ["host=h user='admin ' password=x", "host=h user=' admin' password=x", "host=h user=admin\\  password=x",
    "postgres://admin%20:x@h/d", "postgres://%20admin:x@h/d", "postgres://h/d?user=admin%20", "jdbc:postgresql://h/d?user=%20admin"]) {
    assert.equal(user("DATABASE_URL", value), null, value);
  }
  assert.equal(user("PGUSER", "admin "), null);
  assert.equal(read("PGUSER='ehr_app '\n"), null); // quotes keep the space, as dotenv and the shell do
});

test("a space that is no part of the role still changes nothing", () => {
  assert.deepEqual(read("PGUSER=ehr_app  \n"), at("ehr_app")); // an unquoted value ends before its trailing spaces
  assert.deepEqual(read("PGUSER=ehr_app # the app\n"), at("ehr_app"));
  assert.deepEqual(read("PGUSER=ehr_app\t\r\n"), at("ehr_app"));
  assert.deepEqual(read(fill("DATABASE_URL=' postgres://ehr_app:{P}@{H}/{D} '\n")), at("ehr_app")); // spaces around the URL
  assert.equal(user("DATABASE_URL", "host=h user='ehr app' password=x"), "ehr app"); // inside the name it is kept
});
