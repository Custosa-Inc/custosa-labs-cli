// T29 (P2, T29-P1-C677): a postgres URL with a password and a remote host is reported as postgres-url-remote-password,
// which core reads as a reliable secret; every other postgres URL keeps postgres-url-password. Remote means a public
// address or a real DNS name (isRemoteHost in secret-patterns.mjs). A real-code sample (T29-P2-C1009) found about 7 in
// 10 app-code postgres URL findings name a dev database (localhost, a compose service, a placeholder host), and the
// remote ones that were not real secrets were regexes and URL grammar lines. Passwords are drawn at run time, so no
// secret-shaped literal sits in this file.
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";

const { scanSecrets } = await import("../lib/inspector/secrets.mjs");
const { isRemoteHost } = await import("../lib/inspector/secret-patterns.mjs");

const KEY = Buffer.alloc(32, 7);
const pw = () => "Q" + randomBytes(12).toString("hex") + "z";
const scan = (line, path = "src/db.ts") =>
  scanSecrets([{ path, text: Buffer.from(line + "\n") }], { key: KEY }).secrets;
const ids = (line) => scan(line).map((s) => s.rule_id);
const REMOTE = "postgres-url-remote-password";
const LOCAL = "postgres-url-password";

const remoteHosts = [
  "ep-cool-name-123456.us-east-2.aws.neon.tech", "aws-0-eu-west-1.pooler.supabase.com", "db.abcdefghijkl.supabase.co",
  "ec2-1-2-3-4.compute-1.amazonaws.com", "dpg-abc123-a.oregon-postgres.render.com", "free-tier.gcp-us-central1.cockroachlabs.cloud",
  "trolley.proxy.rlwy.net", "db.prod.net", "DB.Prod.Net", "db.prod.net.", "xn--bcher-kva.ch", "34.120.10.5", "8.8.8.8",
  "[2606:4700::6810:84e5]",
];
const localHosts = [
  "localhost", "127.0.0.1", "[::1]", "db", "postgres", "pg-primary", "my_db", "10.0.0.5", "192.168.1.20", "172.20.0.3",
  "100.64.0.1", "169.254.169.254", "0.0.0.0", "255.255.255.255", "224.0.0.1", "db.internal", "pg.local", "db.lan",
  "app.localhost", "pg.default.svc", "pg.default.svc.cluster.local", "db.docker", "host.docker.internal", "db.test",
  "db.invalid", "db.example", "example.com", "db.example.org", "db.example.net", "your-host.com", "yourdomain.com",
  "hostname.com", "db.host.com", "xxx.xxx.com", "server.domain.com", "[fe80::1]", "[fd00::5]", "[2001:db8::1]",
  "999.1.1.1", "1.2.3", "-bad-.com", "db.123", "a.b", "${DB_HOST}", "%(host)s", "{host}",
];

test("isRemoteHost: public addresses and real DNS names are remote", () => {
  for (const h of remoteHosts) assert.equal(isRemoteHost(h), true, h);
});

test("isRemoteHost: local, private, reserved, placeholder and malformed hosts are not", () => {
  for (const h of localHosts) assert.equal(isRemoteHost(h), false, h);
});

test("a postgres URL with a remote host is postgres-url-remote-password, one finding", () => {
  for (const h of remoteHosts) {
    assert.deepEqual(ids(`const u = "postgresql://app:${pw()}@${h}:5432/app";`), [REMOTE], h);
    assert.deepEqual(ids(`DATABASE_URL=postgres://app:${pw()}@${h}/app?sslmode=require`), [REMOTE], h);
  }
});

test("a postgres URL with a local or placeholder host stays postgres-url-password", () => {
  for (const h of localHosts.filter((x) => !/[${}%]/.test(x))) {
    assert.deepEqual(ids(`const u = "postgresql://app:${pw()}@${h}:5432/app";`), [LOCAL], h);
  }
});

test("the query form, multi-host URLs, host= and hostaddr= parameters and driver suffixes", () => {
  const p = pw();
  const cases = [
    [`jdbc:postgresql://db.prod.net:5432/app?user=u&password=${p}`, REMOTE],
    [`postgres://u@localhost/app?password=${p}&host=db.prod.net`, REMOTE],
    [`postgres://u@localhost/app?hostaddr=34.120.10.5&password=${p}`, REMOTE],
    [`postgres://u@localhost/app?password=${p}`, LOCAL],
    [`postgres://u:${p}@localhost,db.prod.net:5432/app`, REMOTE],
    [`postgres://u:${p}@db,replica/app`, LOCAL],
    [`postgres://u:${p}@localhost/app?host=db.prod.net`, REMOTE],
    [`postgres://u:${p}@localhost/app?host=/var/run/postgresql`, LOCAL],
    [`postgresql+asyncpg://u:${p}@db.prod.net/app`, REMOTE],
    [`postgresql+psycopg2://u:${p}@db/app`, LOCAL],
    [`POSTGRES://u:${p}@DB.PROD.NET/app`, REMOTE],
  ];
  for (const [line, id] of cases) assert.deepEqual(ids(line), [id], line);
});

test("a local default password on a remote host is a remote finding; on loopback it is none", () => {
  assert.deepEqual(ids("postgres://postgres:postgres@db.prod.net/app"), [REMOTE]);
  assert.deepEqual(ids("postgres://postgres:postgres@localhost/app"), []);
  assert.deepEqual(ids("postgres://postgres:changeme@db.prod.net/app"), []);
  assert.deepEqual(ids("postgres://u:${DB_PASSWORD}@db.prod.net/app"), []);
});

test("regexes and URL grammar lines are not remote findings", () => {
  for (const line of [
    "- pattern: 'postgresql://[^:<]+:[^>@<]+@[^>/]+/\\w+'",
    "if [[ ! $DATABASE_URL =~ ^postgres://([^:<]+):([^>@<]+)@([^>:]+):([^/]+)/(.*)$ ]]; then",
    "// postgresql://[user[:password]@][netloc][:port][/dbname][?param1=value1&...]",
    "postgresql://[user[:password]@]host[:port]/[db][?parameters...]",
  ]) assert.ok(!ids(line).includes(REMOTE), line);
});

test("the fingerprint is the password's, whichever rule reports it", () => {
  const p = pw();
  const [remote] = scan(`a = "postgres://app:${p}@db.prod.net/app"`);
  const [local] = scan(`a = "postgres://app:${p}@db/app"`);
  assert.equal(remote.rule_id, REMOTE);
  assert.equal(local.rule_id, LOCAL);
  assert.equal(remote.fingerprint, local.fingerprint);
});

test("other database schemes keep their own rule on a remote host", () => {
  const p = pw();
  assert.deepEqual(ids(`mysql://app:${p}@db.prod.net/app`), ["mysql-url-password"]);
  assert.deepEqual(ids(`mongodb://app:${p}@db.prod.net/app`), ["mongodb-url-password"]);
  assert.deepEqual(ids(`rediss://app:${p}@cache.prod.net:6380`), ["redis-url-password"]);
});

test("a remote URL joined across string pieces is reported once, under the remote rule", () => {
  const p = pw();
  const found = scan(`const u = "postgres://app:" + "${p}" + "@db.prod.net/app";`);
  assert.deepEqual(found.map((s) => s.rule_id), [REMOTE]);
});
