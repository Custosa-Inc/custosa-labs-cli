/* T29-P3-C896 low 1 (P2 slice on t29-p2-twilio-env-sid): the env-read SID form asked that the first argument name a
 * SID or an account by substring, /sid|account/i, so a name that only holds those letters (insideDigest, residualHash,
 * considerHash, accountsCacheKey) beside a 32-hex literal in a Twilio file was a twilio-auth-token finding. It holds, so
 * the cost was a false hold. Now a word of the name must be sid, account or accountsid (twilio may lead): words split at
 * non-letters and camelCase humps. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomInt } from "node:crypto";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanSecrets } from "../lib/inspector/secrets.mjs";

const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
// at least 6 distinct hex digits, so the placeholder rule never decides a case here. A Fisher-Yates shuffle: a random
// sort comparator left the digits in order about 1 time in 400, and that is a shape placeholder (test at the end).
const hex = () => {
  const d = "0123456789abcdef".split("");
  for (let i = d.length - 1; i > 0; i--) { const j = randomInt(i + 1); [d[i], d[j]] = [d[j], d[i]]; }
  return d.join("").repeat(2);
};
const scan = (line) => scanSecrets([{ path: "sms.js", text: `const twilio = require("twilio");\n${line}\n` }],
  { configDir: temp("custosa-twilio-word-") }).secrets.map((s) => s.rule_id);

test("a name that only holds the letters sid or account is not a SID", () => {
  for (const name of ["insideDigest", "residualHash", "considerHash", "accountsCacheKey", "obsidianKey", "subsidy",
    "settings.CONSIDERATION", "ACCOUNTANT_ID"]) {
    assert.deepEqual(scan(`assert.equal(${name}, "${hex()}");`), [], name);
  }
});

test("a name with a sid or account word still is", () => {
  for (const name of ["accountSid", "accountSID", "AccountSid", "account_sid", "TWILIO_ACCOUNT_SID", "TWILIO_SID",
    "twilioSid", "twilioAccountSid", "sid", "$sid", "process.env.TWILIO_ACCOUNT_SID", "config.twilio.account",
    "os.environ[\"TWILIO_ACCOUNTSID\"]", "settings.twilio_account_sid", "ENV['TWILIOACCOUNTSID']"]) {
    assert.deepEqual(scan(`const client = twilio(${name}, "${hex()}");`), ["twilio-auth-token"], name);
  }
});

// T29-P3-C902 low 1: a digit glued to the word (a second account, TWILIO_SID2) was found before C832 and dropped there
test("a sid or account word may end in digits", () => {
  for (const name of ["TWILIO_SID2", "twilioSid2", "TWILIO_ACCOUNT_SID_2", "accountSid10", "ACCOUNT2", "sid1"]) {
    assert.deepEqual(scan(`const client = twilio(${name}, "${hex()}");`), ["twilio-auth-token"], name);
  }
  for (const name of ["insideDigest2", "accountsCacheKey2", "subsidy3", "sid2x"]) {
    assert.deepEqual(scan(`assert.equal(${name}, "${hex()}");`), [], name);
  }
});

// The token helper itself: hex() once shuffled with a random sort comparator, which left the digits in order about 1
// time in 400. 0123456789abcdef twice is a shape placeholder (C829), so "a name with a sid or account word still is"
// failed about 1 run in 20 (labs-cli ci.yml 48571811092). Every draw must be a token the scan reports.
test("the token helper never yields a placeholder", () => {
  const dir = temp("custosa-twilio-hex-");
  let dropped = 0;
  for (let i = 0; i < 4000; i++) {
    const text = `const twilio = require("twilio");\nconst client = twilio(accountSid, "${hex()}");\n`;
    if (scanSecrets([{ path: "sms.js", text }], { configDir: dir }).secrets.length === 0) dropped++;
  }
  assert.equal(dropped, 0, `${dropped} of 4000 tokens read as placeholders`);
});
