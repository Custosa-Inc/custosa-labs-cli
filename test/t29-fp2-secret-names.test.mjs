// T29 FP2 slice 1 (T29-P1-C707, practice-audit/checks.md secrets path 1): a secret under a name no pattern knows
// (NEXTAUTH_SECRET, AUTH_SECRET, ENCRYPTION_KEY, COOKIE_SECRET, WEBHOOK_SECRET, an unlisted provider's API key) gave no
// finding in compose, Kubernetes or source files, so no-committed-secrets could pass with it committed. A secret-shaped
// name given a random-looking literal is now a finding (generic-named-secret). A value read from the environment, a
// placeholder, a short value or a key that is public by design (publishable, anon, NEXT_PUBLIC_) stays out.
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomInt } from "node:crypto";

const { scanSecrets } = await import("../lib/inspector/secrets.mjs");

const KEY = Buffer.alloc(32, 7);
const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const HEX = "0123456789abcdef";
// Values are made at run time, so no literal in this file reads as a key to a secret scanner. Each holds a digit and
// both cases (or hex digits and letters), as a generated secret does.
const rand = (n, set = ALNUM) => {
  for (;;) {
    const v = Array.from({ length: n }, () => set[randomInt(set.length)]).join("");
    if ([/[a-z]/, /[A-Z]/, /[0-9]/].filter((re) => re.test(v)).length >= 2) return v;
  }
};
const scan = (text, path) => scanSecrets([{ path, text: Buffer.from(text + "\n") }], { key: KEY }).secrets;
const ids = (text, path) => scan(text, path).map((s) => s.rule_id);

const SECRET = () => rand(32);
const POSITIVE = () => [
  // compose: map form and list form
  ["docker-compose.yml", `services:\n  web:\n    environment:\n      AUTH_SECRET: ${SECRET()}\n`],
  ["docker-compose.yml", `services:\n  web:\n    environment:\n      - COOKIE_SECRET=${SECRET()}\n`],
  ["compose.yaml", `services:\n  web:\n    environment:\n      NEXTAUTH_SECRET: "${SECRET()}"\n`],
  // Kubernetes env entry: name, then value on the next line
  ["k8s/deployment.yaml", `        env:\n          - name: ENCRYPTION_KEY\n            value: "${rand(64, HEX)}"\n`],
  ["k8s/deployment.yaml", `        env:\n          - name: WEBHOOK_SECRET\n            value: ${SECRET()}\n`],
  // source files
  ["src/lib/auth.ts", `export const NEXTAUTH_SECRET = "${SECRET()}";`],
  ["src/lib/crypto.ts", `const encryptionKey = '${rand(64, HEX)}';`],
  ["src/server/webhooks.js", `const webhookSecret = "${SECRET()}";`],
  ["src/server/session.js", `app.use(session({ cookieSecret: "${SECRET()}" }));`],
  ["src/server/client.ts", `const acmeApiKey = \`${SECRET()}\`;`],
  // public, anon, aws and supabase as letters inside a word, not as a word (P3 C1185 lows 1 and 2)
  ["docker-compose.yml", `services:\n  web:\n    environment:\n      CANONICAL_SIGNING_KEY: ${SECRET()}\n`],
  ["docker-compose.yml", `services:\n  web:\n    environment:\n      REPUBLIC_API_KEY: ${SECRET()}\n`],
  ["docker-compose.yml", `services:\n  web:\n    environment:\n      AWSOME_API_KEY: ${SECRET()}\n`],
  ["src/config.ts", `const supabaseishApiKey = "${SECRET()}";`],
  // aws and supabase as the first word, under a name the AWS and Supabase rules don't read (P3 C1188 med 1)
  ["docker-compose.yml", `services:\n  web:\n    environment:\n      SUPABASE_WEBHOOK_SECRET: ${SECRET()}\n`],
  ["docker-compose.yml", `services:\n  web:\n    environment:\n      SUPABASE_AUTH_HOOK_SECRET: ${SECRET()}\n`],
  ["docker-compose.yml", `services:\n  web:\n    environment:\n      SUPABASE_ENCRYPTION_KEY: ${SECRET()}\n`],
  ["docker-compose.yml", `services:\n  web:\n    environment:\n      AWS_WEBHOOK_SECRET: ${SECRET()}\n`],
  ["docker-compose.yml", `services:\n  web:\n    environment:\n      AWS_KMS_SIGNING_KEY: ${SECRET()}\n`],
  ["src/config.ts", `const awsApiToken = "${SECRET()}";`],
  ["app/settings.py", `ACME_API_KEY = "${SECRET()}"`],
  ["app/settings.py", `SIGNING_KEY: str = "${SECRET()}"`],
  ["config/initializers/acme.rb", `ACME_ACCESS_TOKEN = "${SECRET()}"`],
  // config files under names config-password doesn't key on
  ["config/app.json", `{"webhookSecret": "${SECRET()}"}`],
  ["config/production.yml", `acme:\n  api_key: ${SECRET()}\n`],
];

test("FP2: a secret-shaped name given a random literal is a finding (compose, Kubernetes, source, config)", () => {
  for (const [path, text] of POSITIVE()) {
    assert.ok(ids(text, path).length > 0, `${path}: ${text.trim()}`);
  }
});

test("FP2 and FP7: a .env committed and later deleted, with a secret under an unknown name, is a finding from history", () => {
  const blob = { path: ".env.production", text: Buffer.from(`NODE_ENV=production\nAUTH_SECRET=${SECRET()}\n`), commit: "c".repeat(40) };
  const { secrets } = scanSecrets([], { key: KEY, historyBlobs: [blob] });
  assert.deepEqual(secrets.map((s) => [s.rule_id, s.path, s.line, s.in_history]),
    [["generic-named-secret", ".env.production", 2, true]]);
  const tracked = { path: ".env", text: Buffer.from(`COOKIE_SECRET=${SECRET()}\n`), tracked: true };
  assert.deepEqual(scanSecrets([], { key: KEY, envFiles: [tracked] }).secrets.map((s) => s.rule_id), ["generic-named-secret"]);
});

test("FP2: the finding names the line of the value", () => {
  const text = `        env:\n          - name: ENCRYPTION_KEY\n            value: "${rand(64, HEX)}"\n`;
  const [s] = scan(text, "k8s/deployment.yaml");
  assert.equal(s.line, 3);
  const [t] = scan(`// auth\nexport const NEXTAUTH_SECRET = "${SECRET()}";`, "src/lib/auth.ts");
  assert.equal(t.line, 2);
});

test("FP2: values read at run time, placeholders, short values and public keys stay out", () => {
  const clean = [
    ["src/lib/auth.ts", `export const NEXTAUTH_SECRET = process.env.NEXTAUTH_SECRET;`],
    ["src/lib/auth.ts", `const authSecret = process.env["AUTH_SECRET"] ?? "";`],
    ["app/settings.py", `SIGNING_KEY = os.environ["SIGNING_KEY"]`],
    ["app/settings.py", `ACME_API_KEY = os.getenv("ACME_API_KEY")`],
    ["docker-compose.yml", `services:\n  web:\n    environment:\n      AUTH_SECRET: \${AUTH_SECRET}\n`],
    ["docker-compose.yml", `services:\n  web:\n    environment:\n      - COOKIE_SECRET=\${COOKIE_SECRET:?set it}\n`],
    ["k8s/deployment.yaml", `        env:\n          - name: WEBHOOK_SECRET\n            valueFrom:\n              secretKeyRef:\n                name: app\n                key: webhook-secret\n`],
    [".env.example", `NEXTAUTH_SECRET=your-nextauth-secret-goes-here`],
    [".env.example", `AUTH_SECRET=changeme`],
    [".env.example", `ENCRYPTION_KEY=<generate with openssl rand -hex 32>`],
    [".env.example", `WEBHOOK_SECRET=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx`],
    ["src/lib/auth.ts", `const cookieSecret = "dev-only";`],
    ["src/firebase.ts", `export const NEXT_PUBLIC_FIREBASE_API_KEY = "${SECRET()}";`],
    ["src/stripe.ts", `const STRIPE_PUBLISHABLE_KEY = "${SECRET()}";`],
    ["src/supabase.ts", `const SUPABASE_ANON_KEY = "${SECRET()}";`],
    ["src/supabase.ts", `const anonKey = "${SECRET()}";`],
    ["src/mail.ts", `const MAILGUN_API_KEY = "${["pubkey", rand(32, HEX)].join("-")}";`], // Mailgun's public validation key
    ["src/env.ts", `export const VITE_ACME_API_KEY = "${SECRET()}";`],
    ["src/env.ts", `export const REACT_APP_ACME_API_KEY = "${SECRET()}";`],
    ["src/aws.ts", `const awsSessionToken = "${SECRET()}";`],
    ["src/lib/crypto.ts", `const encryptionKey = deriveKey(masterSecret, salt);`],
    ["src/lib/crypto.ts", `const webhookSecret = config.webhooks.secret;`],
    ["infra/secrets.tf", `secret_name = "prod/app/${SECRET()}"`],
    ["src/routes.ts", `const SECRET_NAME = "${SECRET()}";`],
    // a zod schema and a non-null read in env.ts, which CONFIG_FILE takes for a config file by name
    ["src/env.ts", `  BLINKPOS_API_KEY: z.string().min(1).optional(),`],
    ["src/env.ts", `  NETWORK_ENCRYPTION_KEY: z.string().min(32),`],
    ["src/envs.ts", `const NEXTAUTH_SECRET = process.env.NEXTAUTH_SECRET!`],
    // Supabase config.toml reads "env(NAME)" from the environment
    ["supabase/config.toml", `auth_token = "env(SUPABASE_AUTH_SMS_TWILIO_AUTH_TOKEN)"`],
    // documentation values
    ["README.md", `NEXTAUTH_SECRET="generate-with-openssl-rand-base64-32"`],
    ["docs/ENV.md", `COOKIE_SECRET=minimum_32_characters_long_secret_here`],
    ["docs/RUN.md", `ENCRYPTION_KEY="any_32_character_string_here___!"`],
    ["docs/RUN.md", `ENCRYPTION_KEY="herhangi_32_karakterlik_bir_deger!"`],
    ["docs/SETUP.md", `NEXTAUTH_SECRET=myapp-dev-secret-change-this-in-production-${rand(6)}`],
    ["docs/API.md", `  "access_token": "${["eyJ0eXAiOiJKV1Qi", "LCJhbGciOiJIUzI1NiJ9"].join("")}...",`],
    ["docs/BOT.md", `TELEGRAM_BOT_TOKEN=${["123456789", "ABC-DEF1234ghIkl-zyx57W2v1u123ew11"].join(":")}`],
  ];
  for (const [path, text] of clean) assert.deepEqual(ids(text, path), [], `${path}: ${text.trim()}`);
});
