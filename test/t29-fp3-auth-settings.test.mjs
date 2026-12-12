// T29 FP3 slice 2 (T29-P1-C707, work map I-6): the rest of Supabase's auth settings reach the fact document. The
// collector already read email confirmation, anonymous sign-ins, OTP expiry and refresh token rotation from
// GET /v1/projects/{ref}/config/auth, but the contract had no keys for them, so core's platform-auth-settings passed a
// project with any of them unsafe. The new keys are optional in the schema; the existing login_rate_limited, always
// not_read on Supabase before, is read from the same auth config's sign-in rate limits.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as P from "../lib/inspector/platform.mjs";
import { readFileSync } from "node:fs";

const FACT_SCHEMA = JSON.parse(readFileSync(new URL("../lib/inspector/contracts/fact_document.schema.json", import.meta.url), "utf8"));

const { collectPlatform, toFactPlatform, CONTRACT_KEYS } = P;
const CONTRACT_KEYS_ADDED = P.CONTRACT_KEYS_ADDED ?? [];
const KEYS = ["email_confirmation_required", "anonymous_sign_ins_off", "otp_expiry_1h", "refresh_token_rotation",
  "login_rate_limited"];
const supabase = (settings, extra = {}) => toFactPlatform({ provider: "supabase", status: "ok", settings, ...extra });
const pick = (out) => KEYS.map((k) => out.platform.settings[k]);
const SAFE = { email_confirmation_required: true, anonymous_sign_ins_enabled: false, otp_expiry_seconds: 3600,
  refresh_token_rotation: true, login_rate_limited: true };

test("the four new keys are the schema's optional settings, and the CLI sends them", () => {
  const settings = FACT_SCHEMA.properties.platform.properties.settings;
  const optional = Object.keys(settings.properties).filter((k) => !settings.required.includes(k));
  assert.deepEqual(CONTRACT_KEYS_ADDED, optional);
  assert.deepEqual(CONTRACT_KEYS, [...settings.required, ...optional]);
});

test("Supabase's auth settings set the five keys", () => {
  assert.deepEqual(pick(supabase(SAFE)), ["on", "on", "on", "on", "on"]);
  assert.deepEqual(pick(supabase({ email_confirmation_required: false, anonymous_sign_ins_enabled: true,
    otp_expiry_seconds: 3601, refresh_token_rotation: false, login_rate_limited: false })), ["off", "off", "off", "off", "off"]);
  assert.deepEqual(pick(supabase({ ...SAFE, otp_expiry_seconds: 60 })), ["on", "on", "on", "on", "on"]);
});

test("a setting that wasn't read, or isn't the right type, stays not_read", () => {
  for (const v of [null, undefined, "3600", 1.5]) {
    const out = supabase({ email_confirmation_required: v, anonymous_sign_ins_enabled: v, otp_expiry_seconds: v,
      refresh_token_rotation: v, login_rate_limited: v });
    assert.deepEqual(pick(out), Array(5).fill("not_read"), String(v));
  }
  const out = supabase({}, { errors: [{ read: "auth_config", reason: "http_403" }] });
  assert.equal(out.collection.status, "truncated");
  assert.deepEqual(pick(out), Array(5).fill("not_read"));
});

test("other providers send the new keys as not_offered", () => {
  for (const provider of ["rds", "cloudsql", "azure", "firebase"]) {
    const out = toFactPlatform({ provider, status: "ok", settings: SAFE });
    for (const k of KEYS.slice(0, 4)) assert.equal(out.platform.settings[k], "not_offered", `${provider} ${k}`);
  }
});

const TOKEN = "sb\x70_\x30123456789abcdef0123456789abcdef01234567";
async function readAuth(auth) {
  const fetch = async (url) => {
    const u = new URL(url);
    return u.pathname.endsWith("/config/auth") ? new Response(JSON.stringify(auth)) : new Response("{}", { status: 404 });
  };
  const res = await collectPlatform({ provider: "supabase", token: TOKEN, project_ref: "abcdefghijklmnopqrst" }, { fetch });
  return res.settings.login_rate_limited;
}

test("the collector reads login_rate_limited from the sign-in rate limits", async () => {
  assert.equal(await readAuth({ rate_limit_verify: 30, rate_limit_token_refresh: 150 }), true);
  // 0 or a missing limit isn't a limit this read can judge: not_read, so a person looks (work map I-6)
  assert.equal(await readAuth({ rate_limit_verify: 0, rate_limit_token_refresh: 150 }), null);
  assert.equal(await readAuth({ rate_limit_verify: 30, rate_limit_token_refresh: 0 }), null);
  assert.equal(await readAuth({ rate_limit_verify: 30 }), null);
  assert.equal(await readAuth({ rate_limit_verify: "30", rate_limit_token_refresh: 150 }), null);
});
