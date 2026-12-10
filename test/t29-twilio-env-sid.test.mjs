/* T29 weak-spots.md section 2, the Twilio line (P2 CLAIM T29-P2-C823, under T29-P1-C594 point 1): "an env-read SID
 * beside a literal token is not seen". The SDKs take the account SID and the auth token by position:
 * twilio(sid, token), new Twilio(...), Client(...), Twilio.init(...), Twilio::REST::Client.new(...). With the SID read
 * from the environment, a config path or a variable and the token written in, the token is a twilio-auth-token
 * finding, as it is beside a literal SID. Only in a file that names Twilio, only when the first argument names a SID
 * or an account (so a digest compared in a Twilio file is not a token), and with the same placeholder rule. Twilio is
 * not on the fail list, so the finding holds. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomInt } from "node:crypto";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanSecrets } from "../lib/inspector/secrets.mjs";

const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const hex = (n) => Array.from({ length: n }, () => "0123456789abcdef"[randomInt(16)]).join("");
const scan = (path, text, configDir) => scanSecrets([{ path, text }], { configDir }).secrets;

const FOUND = [
  ["sms.ts", 'import twilio from "twilio";', (t) => `const client = twilio(process.env.TWILIO_ACCOUNT_SID, "${t}");`],
  ["sms.ts", 'import { Twilio } from "twilio";', (t) => `const client = new Twilio(process.env["TWILIO_ACCOUNT_SID"], '${t}');`],
  ["sms.js", 'const twilio = require("twilio");', (t) => `const client = twilio(accountSid, \`${t}\`);`],
  ["sms.js", 'const twilio = require("twilio");', (t) => `const client = twilio(config.twilio.accountSid, "${t}");`],
  ["sms.py", "from twilio.rest import Client", (t) => `client = Client(os.environ["TWILIO_ACCOUNT_SID"], "${t}")`],
  ["sms.py", "from twilio.rest import Client", (t) => `client = Client(os.getenv("TWILIO_ACCOUNT_SID"), '${t}')`],
  ["sms.py", "from twilio.rest import Client", (t) => `client = Client(settings.TWILIO_ACCOUNT_SID, "${t}")`],
  ["sms.rb", "require 'twilio-ruby'", (t) => `client = Twilio::REST::Client.new(ENV['TWILIO_ACCOUNT_SID'], '${t}')`],
  ["Sms.java", "import com.twilio.Twilio;", (t) => `Twilio.init(System.getenv("TWILIO_ACCOUNT_SID"), "${t}");`],
  ["sms.php", "use Twilio\\Rest\\Client;", (t) => `$client = new Client(getenv('TWILIO_ACCOUNT_SID'), "${t}");`],
  ["sms.php", "use Twilio\\Rest\\Client;", (t) => `$client = new Client($sid, "${t}");`],
];

test("a literal token after an env-read, config or variable SID is a twilio-auth-token finding on the token's line", () => {
  const configDir = temp("custosa-twilio-");
  for (const [path, head, line] of FOUND) {
    const text = `${head}\n${line(hex(32))}\n`;
    const got = scan(path, text, configDir);
    assert.deepEqual(got.map((s) => [s.rule_id, s.line]), [["twilio-auth-token", 2]], text);
  }
  // across lines, the finding is on the token's line
  const text = `import twilio from "twilio";\nconst client = twilio(\n  process.env.TWILIO_ACCOUNT_SID,\n  "${hex(32)}",\n);\n`;
  assert.deepEqual(scan("sms.ts", text, configDir).map((s) => [s.rule_id, s.line]), [["twilio-auth-token", 4]]);
});

test("the twins stay quiet: both values read at run time, a placeholder, a wrong length, no SID name, no Twilio", () => {
  const configDir = temp("custosa-twilio-");
  const quiet = [
    "const client = twilio(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN);",
    `client = Client(os.environ["TWILIO_ACCOUNT_SID"], os.environ["TWILIO_AUTH_TOKEN"])`,
    `const client = twilio(process.env.TWILIO_ACCOUNT_SID, "${"0".repeat(32)}");`,
    `const client = twilio(process.env.TWILIO_ACCOUNT_SID, "${"ab".repeat(16)}");`,
    `const client = twilio(process.env.TWILIO_ACCOUNT_SID, "your_auth_token");`,
    `const client = twilio(process.env.TWILIO_ACCOUNT_SID, "${hex(33)}");`,
    `const client = twilio(process.env.TWILIO_ACCOUNT_SID, "${hex(31)}");`,
    // a digest or an id compared in a file that names Twilio: the first argument names no SID or account
    `assert.equal(digest, "${hex(32)}");`,
    `expect(messageHash).toBe("x", "${hex(32)}");`,
    `cache.set(key, "${hex(32)}");`,
  ];
  for (const line of quiet) {
    assert.deepEqual(scan("sms.ts", `import twilio from "twilio";\n${line}\n`, configDir), [], line);
  }
  // the same call in a file that never names Twilio
  assert.deepEqual(scan("x.ts", `const c = sms(process.env.ACCOUNT_SID, "${hex(32)}");\n`, configDir), []);
});

test("the form scans in linear time on a long file of near misses", () => {
  const configDir = temp("custosa-twilio-");
  const text = `import twilio from "twilio";\n${"x(process.env.TWILIO_ACCOUNT_SID.a.b.c.d, ".repeat(25_000)}\n`;
  const t0 = process.hrtime.bigint();
  assert.deepEqual(scan("big.ts", text, configDir), []);
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  assert.ok(ms < 2_000, `${ms} ms on ${text.length} characters`);
});
