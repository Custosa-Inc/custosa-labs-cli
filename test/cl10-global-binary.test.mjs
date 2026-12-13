/* T29 CL10: assistants start the globally installed custosa command (`custosa inspect --stdio`), never
   `npx -y custosa@<version>`, whose cold install of about 170 MB can pass a host's server start timeout. The version pin
   moves to setup: it needs the custosa command on the PATH at its own version, and otherwise changes nothing and
   prints one line with the exact command to run. Claude Code's entry is kept in the user scope setup writes; an entry
   in another scope is named with the command to remove it, never removed and restored scope by scope. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { main } from "../lib/setup.mjs";
import { CLIENTS, INSPECT, NAME, VERSION } from "../lib/clients.mjs";

const plain = (t) => t;
const INSTALL = `npm i -g custosa@${VERSION}`;
const OURS = { command: "custosa", args: ["inspect", "--stdio"] };

function computer({ bins = ["claude", "custosa"], dirs = [".cursor", ".codex"], replies = {}, installed = VERSION } = {}) {
  const home = mkdtempSync(join(tmpdir(), "custosa-cl10-"));
  for (const d of dirs) mkdirSync(join(home, d), { recursive: true });
  const calls = [], lines = [];
  const ctx = {
    home, platform: "darwin", env: {}, self: ["custosa"], interactive: false, dryRun: false,
    style: { bold: plain, dim: plain, green: plain, red: plain, yellow: plain },
    which: (c) => (bins.includes(c) ? `/usr/local/bin/${c}` : null),
    run(cmd, args) {
      const line = [cmd, ...args].join(" ");
      calls.push(line);
      if (line === "custosa --version") return { status: 0, stdout: `${installed}\n` };
      const reply = typeof replies[line] === "function" ? replies[line]() : replies[line];
      return reply ?? { status: line.startsWith("claude mcp get") ? 1 : 0, stdout: "" };
    },
    out: (l = "") => lines.push(l),
    ask: async () => true, input: async () => "", choose: async (q, c, fallback) => fallback,
  };
  const read = (f) => readFileSync(join(home, f), "utf8");
  return { ctx, home, calls, read, output: () => lines.join("\n") };
}

test("CL10: every entry launches the custosa command directly, never npx", async () => {
  assert.deepEqual([...INSPECT], ["custosa", "inspect", "--stdio"]);
  const pc = computer();
  assert.equal(await main("setup", { yes: true }, pc.ctx), 0, pc.output());
  assert.ok(pc.calls.includes(`claude mcp add --scope user ${NAME} -- custosa inspect --stdio`), pc.calls.join("\n"));
  assert.deepEqual(JSON.parse(pc.read(".cursor/mcp.json")).mcpServers[NAME], OURS);
  assert.match(pc.read(".codex/config.toml"), /command = "custosa"\nargs = \["inspect", "--stdio"\]/);
  assert.doesNotMatch(JSON.stringify([pc.calls, pc.read(".cursor/mcp.json"), pc.read(".codex/config.toml")]), /npx|custosa@/);
});

test("CL10: on Windows the command runs through cmd /c (npm installs custosa.cmd)", async () => {
  const pc = computer({ bins: ["custosa"], dirs: [".cursor"] });
  pc.ctx.platform = "win32";
  assert.equal(await main("setup", { yes: true }, pc.ctx), 0, pc.output());
  assert.deepEqual(JSON.parse(pc.read(".cursor/mcp.json")).mcpServers[NAME], { command: "cmd", args: ["/c", "custosa", "inspect", "--stdio"] });
});

for (const [name, opts, says] of [
  ["no custosa command", { bins: ["claude"] }, `The custosa command isn’t installed. Run ${INSTALL}, then custosa setup.`],
  ["another version", { installed: "0.0.1" }, `The custosa command is version 0.0.1, not ${VERSION}. Run ${INSTALL}, then custosa setup.`],
]) {
  test(`CL10: setup with ${name} changes nothing and prints the one install line`, async () => {
    const pc = computer(opts);
    assert.equal(await main("setup", { yes: true }, pc.ctx), 1);
    assert.ok(pc.output().split("\n").includes(says), pc.output());
    assert.equal(existsSync(join(pc.home, ".cursor", "mcp.json")), false);
    assert.equal(existsSync(join(pc.home, ".codex", "config.toml")), false);
    assert.deepEqual(pc.calls.filter((c) => c.startsWith("claude")), []);
  });
}

test("CL10: remove needs no custosa command", async () => {
  const pc = computer({ bins: ["claude"], replies: { [`claude mcp get ${NAME}`]: { status: 0, stdout: `${NAME}:\n  Scope: User config\n  Command: custosa\n  Args: inspect --stdio\n` } } });
  assert.equal(await main("remove", { yes: true }, pc.ctx), 0, pc.output());
  assert.ok(pc.calls.includes(`claude mcp remove ${NAME} --scope user`), pc.calls.join("\n"));
});

const oldEntry = (scope) => ({ status: 0, stdout: `${NAME}:\n  Scope: ${scope}\n  Type: stdio\n  Command: npx\n  Args: -y custosa@0.0.1 inspect --stdio\n` });

test("CL10: an old user-scope Claude Code entry is replaced in the user scope, nothing restored", async () => {
  const pc = computer({ dirs: [], replies: { [`claude mcp get ${NAME}`]: oldEntry("User config") } });
  assert.equal(await main("setup", { yes: true }, pc.ctx), 0, pc.output());
  assert.deepEqual(pc.calls.filter((c) => c.startsWith("claude") && !c.startsWith("claude mcp get")),
    [`claude mcp remove ${NAME} --scope user`, `claude mcp add --scope user ${NAME} -- custosa inspect --stdio`]);
});

for (const [scope, label] of [["local", "Local config (private to you in this project)"], ["project", "Project config (shared via .mcp.json)"]]) {
  test(`CL10: an old ${scope}-scope Claude Code entry is named with the command to remove it, not touched`, async () => {
    const pc = computer({ dirs: [], replies: { [`claude mcp get ${NAME}`]: oldEntry(label) } });
    assert.equal(await main("setup", { yes: true }, pc.ctx), 1);
    assert.deepEqual(pc.calls.filter((c) => c.startsWith("claude") && !c.startsWith("claude mcp get")), []);
    assert.match(pc.output(), new RegExp(`Claude Code has an older ${NAME} entry in its ${scope} scope\\. Run claude mcp remove ${NAME} --scope ${scope}, then custosa setup\\.`));
  });
}

test("CL10: no scope-restore code is left", () => {
  const src = readFileSync(new URL("../lib/clients.mjs", import.meta.url), "utf8");
  for (const gone of ["claudeClear", "claudePrior", "claudeEntryIn", "ClaudeEntryUnreadable", "projectPlaces", "add-json", "npx"]) {
    assert.ok(!src.includes(gone), `lib/clients.mjs still has ${gone}`);
  }
  assert.ok(CLIENTS.find((c) => c.id === "claude-code"));
});

test("CL10: doctor checks the custosa command and its version, with the install line when it is wrong", async () => {
  const { runDoctor } = await import("../lib/doctor.mjs");
  const says = async (which, version) => {
    const home = mkdtempSync(join(tmpdir(), "custosa-cl10-doctor-"));
    const lines = [];
    await runDoctor({ env: { CUSTOSA_CONFIG_DIR: join(home, "c"), CUSTOSA_EVALUATOR_URL: "http://127.0.0.1:9", PGSERVICEFILE: "/nonexistent" },
      home, platform: "linux", out: (l) => lines.push(l), offline: true, which: (c) => (c === "custosa" ? which : null),
      run: (cmd, args) => ([cmd, ...args].join(" ") === "custosa --version" ? { status: 0, stdout: `${version}\n` } : { status: 1, stdout: "" }) });
    return lines.filter((l) => /custosa command|npx/.test(l));
  };
  assert.deepEqual(await says("/usr/local/bin/custosa", VERSION), [`PASS  custosa command: ${VERSION} (/usr/local/bin/custosa)`]);
  assert.deepEqual(await says("/usr/local/bin/custosa", "0.0.1"), [`WARN  custosa command: version 0.0.1 (/usr/local/bin/custosa), not ${VERSION}. Run ${INSTALL}.`]);
  assert.deepEqual(await says(null, VERSION), [`WARN  custosa command: not installed, so no assistant can start the inspector. Run ${INSTALL}.`]);
});
