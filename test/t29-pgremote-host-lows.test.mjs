// T29 (P2, P3 C1080 lows 1 to 3): isRemoteHost on the forms P3's host probe read wrong.
// - Low 1: a placeholder word in a lower label of a real name (host.acme-health.com) no longer makes it local. A host is
//   local when a strong placeholder label (your-*, my-host, xx, placeholder, changeme, db-host) is anywhere, or when
//   the registered name, the label just before the top-level domain, is a placeholder word (host.com, db.host.com,
//   server.domain.com).
// - Low 2: an IPv4-mapped IPv6 address ([::ffff:8.8.8.8], [::ffff:808:808]) reads as its IPv4.
// - Low 3: wildcard DNS names that embed an address (nip.io, sslip.io) read as that address; localtest.me and lvh.me
//   always point at loopback.
import { test } from "node:test";
import assert from "node:assert/strict";

const { isRemoteHost } = await import("../lib/inspector/secret-patterns.mjs");

test("a placeholder word in a lower label of a real name is remote (low 1)", () => {
  for (const h of ["db.server.acme-health.com", "host.acme-health.com", "ip.acme-health.com", "server1.acme.io",
    "domain.acme-health.org", "address.book-api.com", "pg.hostname.acme.dev"]) assert.equal(isRemoteHost(h), true, h);
});

test("placeholder hosts stay local (low 1)", () => {
  for (const h of ["your-db-host.com", "yourhost.com", "host.com", "hostname.com", "server.domain.com", "my-host.net",
    "db.your-project.supabase.co", "xxx.supabase.co", "placeholder.neon.tech", "changeme.acme.com", "db-host.com",
    "host.domain.ip.com", "database-host.net"]) assert.equal(isRemoteHost(h), false, h);
});

test("an IPv4-mapped IPv6 address reads as its IPv4 (low 2)", () => {
  assert.equal(isRemoteHost("[::ffff:8.8.8.8]"), true);
  assert.equal(isRemoteHost("[::ffff:808:808]"), true);
  assert.equal(isRemoteHost("[::FFFF:34.120.10.5]"), true);
  for (const h of ["[::ffff:127.0.0.1]", "[::ffff:10.0.0.5]", "[::ffff:7f00:1]", "[::ffff:c0a8:114]", "[::ffff:999.1.1.1]"]) {
    assert.equal(isRemoteHost(h), false, h);
  }
});

test("nip.io and sslip.io names read as the address they embed; localtest.me and lvh.me are loopback (low 3)", () => {
  for (const h of ["127.0.0.1.nip.io", "app.127.0.0.1.nip.io", "10.0.0.5.nip.io", "192-168-1-20.sslip.io",
    "db-127-0-0-1.sslip.io", "localtest.me", "db.localtest.me", "lvh.me", "api.lvh.me"]) assert.equal(isRemoteHost(h), false, h);
  for (const h of ["8.8.8.8.nip.io", "34-120-10-5.sslip.io", "db.34.120.10.5.nip.io"]) assert.equal(isRemoteHost(h), true, h);
  // a nip.io name with no address in it isn't loopback: it stays a real name
  assert.equal(isRemoteHost("customer.nip.io"), true);
});
