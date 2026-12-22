/* `custosa setup` in a real terminal (a pty from python3): Ctrl-C while `custosa login` waits stops the sign-in,
 * not the terminal, and setup carries on. The evaluator is the local stub; HOME and CUSTOSA_CONFIG_DIR are temporary. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stub } from "./stub-evaluator.mjs";
import { DRIVER, HAS_PTY } from "./pty-driver.mjs";

const BIN = fileURLToPath(new URL("../bin/custosa.mjs", import.meta.url));
/* Setup needs the custosa command on the PATH at this version (T29 CL10): a stand-in that runs this checkout. */
function custosaOnPath(home) {
  const dir = join(home, "bin");
  mkdirSync(dir);
  writeFileSync(join(dir, "custosa"), `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(BIN)} "$@"\n`);
  chmodSync(join(dir, "custosa"), 0o755);
  return `${dir}${delimiter}${process.env.PATH}`;
}

/* T29 CL2: a project folder that names the [phisc] entry, and that entry, in the temporary home folder */
function boundProject(home) {
  const app = join(home, "work", "app");
  mkdirSync(join(app, ".git"), { recursive: true });
  mkdirSync(join(app, ".custosa"));
  writeFileSync(join(app, ".custosa", "config.json"), JSON.stringify({ pg_service: "phisc" }));
  writeFileSync(join(home, "pg_service.conf"), "[phisc]\nhost=localhost\ndbname=app\nuser=phisc_ro\n");
  return app;
}

test("Ctrl-C during custosa login stops the sign-in in a cooked terminal, and setup goes on", { skip: !HAS_PTY && "needs python3 with pty" }, async () => {
  const s = await stub((call) => (call.url === "/v1/device/start"
    ? { status: 200, json: { device_code: "devcode_ABCDEFGHIJKLMNOP", user_code: "WDJB-MJHT", verification_uri: "https://auth.custosa.com/device",
      verification_uri_complete: "https://auth.custosa.com/device?code=WDJB-MJHT", expires_in: 600, interval: 1 } }
    : { status: 400, json: { error: "authorization_pending" } }));
  try {
    const home = mkdtempSync(join(tmpdir(), "custosa-pty-"));
    mkdirSync(join(home, ".cursor"));
    const driver = join(home, "driver.py");
    writeFileSync(driver, DRIVER);
    const env = { PATH: custosaOnPath(home), HOME: home, CUSTOSA_CONFIG_DIR: join(home, "cfg"), CUSTOSA_EVALUATOR_URL: s.url, NO_COLOR: "1", PGSERVICEFILE: join(home, "pg_service.conf") };
    const cwd = boundProject(home); // T29 CL2: setup binds and marks the project it runs in, so it runs in one of its own
    // T29 CN15 (C1470 med 1): setup marks the environment (the "> " chooser) before sign-in now
    const steps = [["Add PHI Schema Check to Cursor?", "\r"], ["> ", "\r"], ["Sign in to PHI Schema Check now?", "\r"], ["Waiting for you to approve", "\x03"]];
    const child = spawn("python3", [driver, JSON.stringify(steps), JSON.stringify([process.execPath, BIN, "setup", "--client", "cursor"])], { env, cwd });
    let text = "";
    child.stdout.on("data", (d) => { text += d; });
    await new Promise((ok) => child.on("close", ok));
    assert.doesNotMatch(text, /MISSING/, text);
    assert.match(text, /EXIT 0/, text);
    assert.match(text, /Sign in  Run custosa login in a terminal/, text);
    assert.match(text, /Environment  marked unknown/, text);
    assert.doesNotMatch(text, /\^C.*\n.*Waiting/, "the sign-in stopped at Ctrl-C");
  } finally { await s.close(); }
});

test("when custosa login can't show the evaluator's sign-in page (not on the allowlist), setup says sign-in isn't available yet", { skip: !HAS_PTY && "needs python3 with pty" }, async () => {
  const s = await stub((call) => (call.url === "/v1/device/start"
    ? { status: 200, json: { device_code: "devcode_ABCDEFGHIJKLMNOP", user_code: "WDJB-MJHT", verification_uri: "https://login.example.test/device",
      verification_uri_complete: "https://login.example.test/device?code=WDJB-MJHT", expires_in: 600, interval: 1 } }
    : { status: 400, json: { error: "authorization_pending" } }));
  try {
    const home = mkdtempSync(join(tmpdir(), "custosa-pty-"));
    mkdirSync(join(home, ".cursor"));
    const driver = join(home, "driver.py");
    writeFileSync(driver, DRIVER);
    const env = { PATH: custosaOnPath(home), HOME: home, CUSTOSA_CONFIG_DIR: join(home, "cfg"), CUSTOSA_EVALUATOR_URL: s.url, NO_COLOR: "1", PGSERVICEFILE: join(home, "pg_service.conf") };
    const cwd = boundProject(home); // T29 CL2: setup binds and marks the project it runs in, so it runs in one of its own
    // T29 CN15 (C1470 med 1): the environment chooser comes before sign-in
    const steps = [["Add PHI Schema Check to Cursor?", "\r"], ["> ", "\r"], ["Sign in to PHI Schema Check now?", "\r"], ["isn’t available yet", ""]];
    const child = spawn("python3", [driver, JSON.stringify(steps), JSON.stringify([process.execPath, BIN, "setup", "--client", "cursor"])], { env, cwd });
    let text = "";
    child.stdout.on("data", (d) => { text += d; });
    await new Promise((ok) => child.on("close", ok));
    assert.doesNotMatch(text, /MISSING/, text);
    assert.match(text, /EXIT 0/, text);
    assert.match(text, /Sign in  PHI Schema Check sign-in <?isn’t available yet>?\. Try again later with custosa login\./, text);
    assert.equal(s.calls.filter((c) => c.url === "/v1/device/poll").length, 0, "nothing polled");
  } finally { await s.close(); }
});
