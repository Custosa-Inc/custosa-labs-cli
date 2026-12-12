// T29 (P2, P3 C1109 lows 1 and 2): isRemoteHost on the forms P3's second host probe read wrong.
// - Low 1: an IPv4-mapped address written out in full ([0:0:0:0:0:ffff:8.8.8.8]) or IPv4-translated
//   ([::ffff:0:8.8.8.8]) reads as its IPv4, as the short form already does.
// - Low 2: a placeholder word as the top-level label (db.server, pg.host, even the real .host TLD), or as the
//   registered name under a two-part suffix (host.co.uk), stays local.
import { test } from "node:test";
import assert from "node:assert/strict";

const { isRemoteHost } = await import("../lib/inspector/secret-patterns.mjs");

test("an IPv4-mapped or IPv4-translated address in any spelling reads as its IPv4 (low 1)", () => {
  for (const h of ["[0:0:0:0:0:ffff:8.8.8.8]", "[0:0:0:0:0:ffff:808:808]", "[::ffff:0:8.8.8.8]", "[::ffff:0:808:808]",
    "[0000:0000:0000:0000:0000:FFFF:34.120.10.5]", "[0::ffff:8.8.8.8]", "[::0:ffff:808:808]"]) {
    assert.equal(isRemoteHost(h), true, h);
  }
  for (const h of ["[0:0:0:0:0:ffff:127.0.0.1]", "[0:0:0:0:0:ffff:7f00:1]", "[::ffff:0:10.0.0.5]", "[::ffff:0:c0a8:114]",
    "[0:0:0:0:0:ffff:999.1.1.1]", "[0:0:0:0:0:0:0:1]", "[::]", "[1::2::3]", "[0:0:0:0:0:0:ffff:8.8.8.8]"]) {
    assert.equal(isRemoteHost(h), false, h);
  }
});

test("a placeholder word as the top-level label or under a two-part suffix stays local (low 2)", () => {
  for (const h of ["db.server", "mydb.domain", "pg.host", "db.hostname", "pg.address", "db.acme.host", "server.co.uk", "host.co.uk",
    "db.host.co.uk", "domain.com.au"]) assert.equal(isRemoteHost(h), false, h);
  for (const h of ["db.acme.co.uk", "host.acme.co.uk", "pg.acme-health.com.au", "server1.acme.co.uk",
    "acme.uk", "db.server.acme.co.uk"]) assert.equal(isRemoteHost(h), true, h);
});

test("the earlier pins hold (C1011, C1029)", () => {
  for (const h of ["host.com", "db.host.com", "server.domain.com", "[::ffff:127.0.0.1]", "127.0.0.1.nip.io"]) {
    assert.equal(isRemoteHost(h), false, h);
  }
  for (const h of ["host.acme-health.com", "[::ffff:8.8.8.8]", "[2600:1f18::1]", "db.abc.supabase.co"]) {
    assert.equal(isRemoteHost(h), true, h);
  }
});
