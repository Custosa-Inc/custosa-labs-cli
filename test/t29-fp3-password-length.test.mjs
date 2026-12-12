// T29 FP3 slice 1 (T29-P1-C707): Supabase's minimum password length reaches the fact document. The collector already
// read password_min_length from GET /v1/projects/{ref}/config/auth, but the contract keys password_min_length_15 and
// password_min_length_8 always went as not_read for Supabase, so core's platform-auth-settings never saw a project
// left at Supabase's 6-character default.
import { test } from "node:test";
import assert from "node:assert/strict";
import { toFactPlatform } from "../lib/inspector/platform.mjs";

const supabase = (settings, extra = {}) => toFactPlatform({ provider: "supabase", status: "ok", settings, ...extra });
const lengths = (out) => [out.platform.settings.password_min_length_15, out.platform.settings.password_min_length_8];

test("Supabase's minimum password length sets password_min_length_15 and _8", () => {
  assert.deepEqual(lengths(supabase({ password_min_length: 6 })), ["off", "off"]);
  assert.deepEqual(lengths(supabase({ password_min_length: 8 })), ["off", "on"]);
  assert.deepEqual(lengths(supabase({ password_min_length: 14 })), ["off", "on"]);
  assert.deepEqual(lengths(supabase({ password_min_length: 15 })), ["on", "on"]);
  assert.deepEqual(lengths(supabase({ password_min_length: 72 })), ["on", "on"]);
});

test("a length that wasn't read, or isn't a whole number, stays not_read", () => {
  for (const v of [null, undefined, "15", 15.5, Number.NaN]) {
    assert.deepEqual(lengths(supabase({ password_min_length: v })), ["not_read", "not_read"], String(v));
  }
  // the auth config read failed: the collection is truncated, and the lengths are not_read
  const out = supabase({ password_min_length: null }, { errors: [{ read: "auth_config", reason: "http_403" }] });
  assert.equal(out.collection.status, "truncated");
  assert.deepEqual(lengths(out), ["not_read", "not_read"]);
});

test("other providers keep the lengths not_read (no read of theirs rests on them)", () => {
  const out = toFactPlatform({ provider: "rds", status: "ok", settings: { password_min_length: 20 } });
  assert.deepEqual(lengths(out), ["not_read", "not_read"]);
});
