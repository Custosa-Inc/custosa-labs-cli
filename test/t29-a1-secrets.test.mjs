// T29 A1 (P2, A1-P2-d1, T29-P1-C1047): false passes in the secret scanner that P5 found (p5-check rows CH-C16-6,
// CH-C16-8 and CH-C16-12). Each test is the row's probe plus controls that must stay quiet. Key-shaped values are
// built at run time, so no key-shaped literal sits in the repo.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { scanSecrets } = await import("../lib/inspector/secrets.mjs");

const configDir = realpathSync(mkdtempSync(join(tmpdir(), "custosa-a1-secrets-")));
const scan = (path, text) => {
  const result = scanSecrets([{ path, text }], { configDir });
  assert.deepEqual(result.truncated, []);
  return result.secrets.map((s) => [s.line, s.rule_id]);
};
// 32 characters of mixed case and digits, joined at run time.
const SECRET = ["Q7mXk2pL", "9vR4tY8w", "Z3nB6cJ1", "hF5dG0sA"].join("");

test("CH-C16-6: a secret name with a camelCase prefix gives a finding", () => {
  // The names generic-app-secret reads at a word start still give its finding.
  for (const name of ["jwtSecret", "APP_JWT_SECRET", "secret_key", "SESSION_SECRET"]) {
    assert.deepEqual(scan("src/a.ts", `const ${name} = "${SECRET}";\n`), [[1, "generic-app-secret"]], name);
  }
  // The same names glued to a prefix (P5's probe) were read by neither generic rule.
  for (const name of ["appJwtSecret", "authSecretKey", "cookieSessionSecret", "mySessionSecret", "apiSecretKey",
    "MyApp-SessionSecret"]) {
    const found = scan("src/a.ts", `const ${name} = "${SECRET}";\n`);
    assert.equal(found.length, 1, `${name}: ${JSON.stringify(found)}`);
    assert.equal(found[0][0], 1, name);
    assert.match(found[0][1], /^generic-(?:app|named)-secret$/, name);
    // config text and the YAML key form too
    assert.equal(scan("config/app.yml", `${name}: ${SECRET}\n`).length, 1, `${name} in YAML`);
    assert.equal(scan("conf/app.properties", `${name}=${SECRET}\n`).length, 1, `${name} in .properties`);
  }
});

test("CH-C16-6 controls: code values and public names under a prefixed name stay quiet", () => {
  for (const name of ["appJwtSecret", "authSecretKey", "cookieSessionSecret"]) {
    for (const value of ["process.env.APP_JWT_SECRET_VALUE", "config.get(\"auth.jwtSecretValue\")",
      "settings.cookieSessionSecretValue", "${COOKIE_SESSION_SECRET_VALUE_X}", "changeme-to-a-random-32-char-string"]) {
      assert.deepEqual(scan("src/a.ts", `const c = { ${name}: ${value} };\n`), [], `${name}: ${value}`);
    }
    assert.deepEqual(scan("src/a.ts", `const ${name} = "${"x".repeat(32)}";\n`), [], `${name} low entropy`);
  }
  // public by design, and the names with their own rules
  assert.deepEqual(scan("src/a.ts", `const publicJwtSecret = "${SECRET}";\n`), []);
});

test("CH-C16-8: a quoted database password that reads like a dotted name gives a finding", () => {
  const compose = "services:\n  db:\n    image: postgres:16\n    environment:\n" +
    "      POSTGRES_PASSWORD: \"config.db.hunter2\"\n      POSTGRES_HOST: db.example.com\n";
  assert.deepEqual(scan("docker-compose.yml", compose), [[5, "database-password-config"]]);
  assert.deepEqual(scan("config.yml", "DB_PASSWORD: \"env.prod.s3cr3t\"\nDB_HOST: db.example.com\n"),
    [[1, "database-password-config"]]);
  assert.deepEqual(scan("config.yml", "DB_PASSWORD: 'settings.Prod.pw9'\nDB_HOST: db.example.com\n"),
    [[1, "database-password-config"]]);
});

test("CH-C16-8 controls: a bare code value under a database password name stays quiet", () => {
  for (const [path, text] of [
    ["config.yml", "DB_PASSWORD: env.prod." + "s3cr3t\nDB_HOST: db.example.com\n"],
    ["config.yml", "DB_PASSWORD: process.env.DB_PASSWORD\nDB_HOST: db.example.com\n"],
    ["src/db.js", "const c = { DB_PASSWORD: process.env.DB_PASSWORD, host: \"db.example.com\" };\n"],
    ["src/db.py", "DB_PASSWORD = settings.DB_PASSWORD\nDB_HOST = \"db.example.com\"\n"],
    ["docker-compose.yml", "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: \"${POSTGRES_PASSWORD}\"\n"],
    ["docker-compose.yml", "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: postgres\n"],
    // a whole known call stays code in quotes: jasypt's ENC(...), the Supabase CLI's env(NAME)
    ["application.yml", "spring.datasource.password: \"ENC(" + "G6N718UuyPE5bHy" + ")\"\nurl: jdbc:postgresql://db.example.com/x\n"],
    ["supabase/config.toml", "DB_PASSWORD = \"env(DB_PASSWORD)\"\nhost = \"db.example.com\"\n"],
    ["config.yml", "DB_PASSWORD: \"getenv(DB_PASSWORD)\"\nDB_HOST: db.example.com\n"],
  ]) assert.deepEqual(scan(path, text), [], `${path}: ${text}`);
});

// A Stripe live key split over two joined literals, built at run time.
const STRIPE = ["sk", "live", "4eC39HqLyjWDarj"].join("_");
const STRIPE_TAIL = "tp7dc4ZK9qR2bX5mNw";

test("CH-C16-12: a backslash at a line end does not carry a literal onto the next line", () => {
  const split = `const k = "${STRIPE}" +\n  "${STRIPE_TAIL}";\n`;
  assert.deepEqual(scan("src/a.js", `const a = "x;\n${split}`), [[2, "stripe-secret-key"]]);
  // P5's probe: the unclosed literal ends in a backslash
  assert.deepEqual(scan("src/a.js", `const a = "x\\\n${split}`), [[2, "stripe-secret-key"]]);
  assert.deepEqual(scan("src/a.js", `const a = 'x\\\n${split}`), [[2, "stripe-secret-key"]]);
  assert.deepEqual(scan("src/a.js", `const a = "x\\\r\n${split.replaceAll("\n", "\r\n")}`), [[2, "stripe-secret-key"]]);
  assert.deepEqual(scan("src/a.py", `a = "x\\\nk = ("${STRIPE}"\n  "${STRIPE_TAIL}")\n`), [[2, "stripe-secret-key"]]);
});

test("CH-C16-12 controls: escaped quotes and joined literals still read as before", () => {
  // an escaped quote inside a closed literal on the line, then the split key
  assert.deepEqual(scan("src/a.js", `const a = "say \\"hi\\"\\\\";\nconst k = "${STRIPE}" +\n  "${STRIPE_TAIL}";\n`),
    [[2, "stripe-secret-key"]]);
  // half a key alone is no finding
  assert.deepEqual(scan("src/a.js", `const a = "x\\\nconst k = "${STRIPE.slice(0, 12)}";\n`), []);
});

// P3's probe (T29-P3-C1837): in JS, Python and shell a backslash before the line end carries the literal on to the
// next line, where its quote closes it. The split key after that quote was found on the base pairing; it must still be.
test("CH-C16-12 (C1837): a literal continued past a backslash line end closes on the next line; the split key after it is found", () => {
  const tail = `"${STRIPE}" + "${STRIPE_TAIL}";\n`;
  assert.deepEqual(scan("src/a.js", `const a = "abc\\\ndef"; const k = ${tail}`), [[2, "stripe-secret-key"]], "double");
  assert.deepEqual(scan("src/a.js", `const a = 'abc\\\ndef'; const k = ${tail}`), [[2, "stripe-secret-key"]], "single");
  assert.deepEqual(scan("src/a.py", `a = "abc\\\ndef"; k = ("${STRIPE}" "${STRIPE_TAIL}")\n`), [[2, "stripe-secret-key"]],
    "python");
  assert.deepEqual(scan("src/a.js", `f("abc\\\ndef", "${STRIPE}" + "${STRIPE_TAIL}");\n`), [[2, "stripe-secret-key"]],
    "call argument");
  assert.deepEqual(scan("src/a.js", `const a = "abc\\\nde\\\nf"; const k = ${tail}`), [[3, "stripe-secret-key"]],
    "two continuations");
  assert.deepEqual(scan("run.sh", `echo "abc\\\ndef"; K="${STRIPE}""${STRIPE_TAIL}"\n`), [[2, "stripe-secret-key"]], "shell");
  assert.deepEqual(scan("run.sh", `echo 'abc\\\ndef'; K='${STRIPE}''${STRIPE_TAIL}'\n`), [[2, "stripe-secret-key"]],
    "shell single quotes");
  assert.deepEqual(scan("src/a.js", `const a = "abc\\\r\ndef"; const k = ${tail.replace("\n", "\r\n")}`),
    [[2, "stripe-secret-key"]], "CRLF");
  // the same split key on a later line, and P5's unclosed literal, stay found
  assert.deepEqual(scan("src/a.js", `const a = "abc\\\ndef";\nconst k = ${tail}`), [[3, "stripe-secret-key"]], "later line");
  assert.deepEqual(scan("src/a.js", `const a = "x\\\nconst k = ${tail}`), [[2, "stripe-secret-key"]], "P5 unclosed");
});

// P5's OBJECT (T29-P5-C140 med 1): a backslash before a line end joins the two lines, inside one literal (JS, Python,
// shell double quotes, a JS template) or between two literals (Python's explicit join, shell's adjacent words). The
// key split there runs as one whole key, so it must be found.
test("C140 med 1: a key split by a backslash line join gives a finding", () => {
  const cases = [
    ["src/a.js", `const k = "${STRIPE}\\\n${STRIPE_TAIL}";\n`, "JS literal"],
    ["src/a.js", "const k = `" + STRIPE + "\\\n" + STRIPE_TAIL + "`;\n", "JS template"],
    ["src/a.py", `k = "${STRIPE}\\\n${STRIPE_TAIL}"\n`, "Python literal"],
    ["src/a.py", `k = "${STRIPE}" \\\n"${STRIPE_TAIL}"\n`, "Python explicit join"],
    ["run.sh", `K="${STRIPE}\\\n${STRIPE_TAIL}"\n`, "shell literal"],
    ["run.sh", `K="${STRIPE}"\\\n"${STRIPE_TAIL}"\n`, "shell adjacent words"],
  ];
  for (const [path, text, name] of cases) {
    assert.deepEqual(scan(path, text), [[1, "stripe-secret-key"]], name);
    assert.deepEqual(scan(path, text.replaceAll("\n", "\r\n")), [[1, "stripe-secret-key"]], `${name} CRLF`);
  }
});

test("C140 med 1 controls: half a key across a line join is no finding, and a join with no key stays quiet", () => {
  assert.deepEqual(scan("src/a.js", `const k = "${STRIPE.slice(0, 12)}\\\nabc";\n`), []);
  assert.deepEqual(scan("src/a.py", `k = "abc" \\\n"def"\n`), []);
  assert.deepEqual(scan("run.sh", `echo "a long line \\\nthat goes on"\n`), []);
  // three pieces over two joins, and a Python triple-quoted string
  assert.deepEqual(scan("src/a.js", `const k = "${STRIPE.slice(0, 10)}\\\n${STRIPE.slice(10)}\\\n${STRIPE_TAIL}";\n`),
    [[1, "stripe-secret-key"]]);
  assert.deepEqual(scan("src/a.py", `k = """${STRIPE}\\\n${STRIPE_TAIL}"""\n`), [[1, "stripe-secret-key"]]);
  // a whole key, then a join and more text: one finding, not one per reading
  assert.deepEqual(scan("src/a.js", `const k = "${STRIPE}${STRIPE_TAIL}\\\nmore";\n`), [[1, "stripe-secret-key"]]);
});

// P5's OBJECT (T29-P5-C140 med 2): a secret name glued to a prefix with no lowercase-to-capital hump.
test("C140 med 2: a glued secret name with no camelCase hump gives a finding", () => {
  for (const name of ["appjwtsecret", "APPJWTSECRET", "APPJwtSecret", "APIJwtSecret", "DBSecretKey", "HMACSecretKey",
    "myappsecretkey", "MYAPPSECRETKEY", "xsessionsecret"]) {
    const found = scan("src/a.ts", `const ${name} = "${SECRET}";\n`);
    assert.equal(found.length, 1, `${name}: ${JSON.stringify(found)}`);
    assert.equal(found[0][0], 1, name);
    assert.match(found[0][1], /^generic-(?:app|named)-secret$/, name);
    assert.equal(scan("config/app.yml", `${name}: ${SECRET}\n`).length, 1, `${name} in YAML`);
  }
});

test("C140 med 2 controls: names that are no secret, public ones and code values stay quiet", () => {
  for (const name of ["secretary", "secretName", "SECRET_PLACEHOLDER", "publicJwtSecret", "PUBLICJwtSecret",
    "PUBLICSecretKey"]) {
    assert.deepEqual(scan("src/a.ts", `const ${name} = "${SECRET}";\n`), [], name);
  }
  for (const name of ["appjwtsecret", "DBSecretKey"]) {
    assert.deepEqual(scan("src/a.ts", `const c = { ${name}: process.env.APP_JWT_SECRET_VALUE };\n`), [], `${name} code`);
    assert.deepEqual(scan("src/a.ts", `const ${name} = "${"x".repeat(32)}";\n`), [], `${name} low entropy`);
  }
  // the names generic-app-secret reads at a word start stay its own
  for (const name of ["APP_JWT_SECRET", "jwtSecret", "secret_key"]) {
    assert.deepEqual(scan("src/a.ts", `const ${name} = "${SECRET}";\n`), [[1, "generic-app-secret"]], name);
  }
});

// The no-hump read (C140 med 2) is for a suffix written as one word (jwtsecret, SecretKey). A snake or kebab suffix
// glued to a prefix stays as before: the look-back decoy in inspector-secrets' offset sweep (Xjwt_secret) gives no
// generic-named-secret, so the line keeps only the generic-app-secret finding (P3 C1837).
test("C140 med 2 controls: a glued snake or kebab suffix is not read by generic-named-secret", () => {
  const other = ["Lp4Wq8Zr", "2Tn6Yb0K", "x5Hd9Mv3", "Cj7Gs1Fa"].join("");
  for (const name of ["Xjwt_secret", "Xjwt-secret", "XSESSION_SECRET", "Xsecret-key", "appjwt_secret"]) {
    assert.deepEqual(scan("b.txt", `${name}=${other}/jwt_secret=${SECRET}\n`), [[1, "generic-app-secret"]], name);
  }
});
