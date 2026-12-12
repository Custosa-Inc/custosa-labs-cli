// T29 FP2 slice 2 (T29-P1-C707, practice-audit/checks.md secrets path 3): a password hardcoded in source code (a .ts,
// .js, .py or .java connection or mail transport) was outside config-password's file types, so no-committed-secrets
// could pass with it committed. Now a password key given a quoted literal in a source file is a finding
// (source-password) when the lines around it name a connection: a host, database, port or server key, or a known
// client call. Positional forms too: new Sequelize(db, user, password) and DriverManager.getConnection(url, user,
// password). Form messages, reads, placeholders and local defaults on loopback stay out.
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomInt } from "node:crypto";

const { scanSecrets } = await import("../lib/inspector/secrets.mjs");

const KEY = Buffer.alloc(32, 7);
const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
// Made at run time, so no literal here reads as a password to a secret scanner.
const pw = () => Array.from({ length: 14 }, () => ALNUM[randomInt(ALNUM.length)]).join("") + "7a";
const scan = (text, path) => scanSecrets([{ path, text: Buffer.from(text + "\n") }], { key: KEY }).secrets;
const ids = (text, path) => scan(text, path).map((s) => `${s.rule_id}:${s.line}`);

const POSITIVE = () => [
  ["src/db.ts", `const pool = new Pool({\n  host: "db.acme-health.com",\n  user: "app",\n  password: "${pw()}",\n  database: "clinic",\n});`, 4],
  ["src/db.ts", `const pool = new Pool({ host: "db", user: "app", password: "${pw()}", database: "clinic" });`, 1],
  ["src/db.ts", `const ds = new DataSource({ type: "postgres", host: "db", username: "app", password: '${pw()}', database: "clinic" });`, 1],
  ["src/knexfile.js", `module.exports = {\n  client: "pg",\n  connection: {\n    host: "10.0.4.12",\n    password: \`${pw()}\`,\n  },\n};`, 5],
  ["app/db.py", `conn = psycopg2.connect(host="db.acme-health.com", dbname="clinic", user="app", password="${pw()}")`, 1],
  ["app/db.py", `engine = mysql.connector.connect(\n    host="db",\n    passwd='${pw()}',\n)`, 3],
  ["app/settings.py", `DATABASES = {\n    "default": {\n        "NAME": "clinic",\n        "USER": "app",\n        "PASSWORD": "${pw()}",\n        "HOST": "db",\n    }\n}`, 5],
  ["src/mail.ts", `nodemailer.createTransport({ host: "smtp.acme.com", auth: { user: "a", pass: "${pw()}" } });`, 1],
  ["src/db.js", `const sequelize = new Sequelize("clinic", "app", "${pw()}", { host: "db", dialect: "postgres" });`, 1],
  ["src/main/java/Db.java", `Connection c = DriverManager.getConnection("jdbc:postgresql://db:5432/clinic", "app", "${pw()}");`, 1],
  ["src/Repo.cs", `var cfg = new DbConfig { Server = "db", Password = "${pw()}" };`, 1],
];

test("FP2 slice 2: a password literal in source beside a connection is a finding, on its line", () => {
  for (const [path, text, line] of POSITIVE()) {
    assert.deepEqual(ids(text, path), [`source-password:${line}`], `${path}: ${text}`);
  }
});

test("FP2 slice 2: messages, reads, placeholders, local defaults on loopback and lines with no connection stay out", () => {
  const clean = [
    // no connection around it: a form, a validation message, a test user
    ["src/forms/login.ts", `const initial = { email: "", password: "" };`],
    ["src/forms/schema.ts", `password: z.string().min(8, { message: "Password is required" }),`],
    ["src/i18n/en.ts", `export default { password: "Password", confirm: "Confirm password" };`],
    ["src/auth.ts", `if (!user) throw new Error("bad"); const hint = { password: "${pw()}" };`],
    // reads
    ["src/db.ts", `const pool = new Pool({ host: process.env.DB_HOST, password: process.env.DB_PASSWORD });`],
    ["app/db.py", `conn = psycopg2.connect(host=os.environ["DB_HOST"], password=os.getenv("DB_PASSWORD"))`],
    ["src/db.ts", `const pool = new Pool({ host: "db", password: \`\${process.env.PGPASSWORD}\` });`],
    ["src/db.ts", `const pool = new Pool({ host: "db", password: config.db.password });`],
    ["src/url.ts", `const pool = new Pool({ host: "db", password: "PGPASSWORD" });`],
    // placeholders and local defaults on loopback
    ["src/db.ts", `const pool = new Pool({ host: "localhost", user: "postgres", password: "postgres" });`],
    ["app/db.py", `conn = psycopg2.connect(host="127.0.0.1", password="password")`],
    ["src/db.ts", `const pool = new Pool({ host: "db", password: "your-password" });`],
    ["src/db.ts", `const pool = new Pool({ host: "db", password: "changeme" });`],
    ["src/db.ts", `const pool = new Pool({ host: "db", password: "<password>" });`],
    // config files are config-password's, never this rule's
    ["config/db.yml", `host: db\npassword: ${pw()}\n`],
  ];
  for (const [path, text] of clean) {
    assert.deepEqual(ids(text, path).filter((i) => i.startsWith("source-password:")), [], `${path}: ${text}`);
  }
});
