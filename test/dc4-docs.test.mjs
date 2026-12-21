/* T29 DC4 (P5 cold C-13, C-14, D-22; CL10 T29-P2-C1181): the docs and tool text say what the code does, read from the
   code so they can't drift. The README's tool count and table follow the tools/list the inspector serves; no shipped
   text tells anyone to run `npx custosa`, since assistants start the installed command (CL10); the README says another
   program named custosa on the PATH clashes; the Node.js floor in the docs is lib/version.mjs's MIN_NODE; the README
   names the folder the inspector's own files are kept in (localstate.mjs, CL9); and no
   reference skill ships that nothing installs or reads. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { TOOLS, INSTRUCTIONS } from "../lib/inspector/tool.mjs";
import { stateRoot } from "../lib/inspector/localstate.mjs";
import { MIN_NODE } from "../lib/version.mjs";

const top = (f) => fileURLToPath(new URL(`../${f}`, import.meta.url));
const read = (f) => readFileSync(top(f), "utf8");
const README = read("README.md");
const WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"];

test("the README's tool count and table name each tool the inspector serves, and no other", () => {
  const said = README.match(/The inspector offers (\w+) MCP tools/);
  assert.ok(said, "README names how many tools the inspector offers");
  assert.equal(said[1], WORDS[TOOLS.length], `README says ${said[1]}, tools/list has ${TOOLS.length}`);
  const section = README.split("## The tools")[1].split("\n## ")[0];
  const rows = [...section.matchAll(/^\| `([a-z_]+)` \|/gm)].map((m) => m[1]).sort();
  assert.deepEqual(rows, TOOLS.map((t) => t.name).sort());
});

test("no shipped text tells anyone to run npx custosa: assistants start the installed command", () => {
  const texts = {
    instructions: INSTRUCTIONS,
    ...Object.fromEntries(TOOLS.map((t) => [t.name, JSON.stringify(t)])),
    "lib/shared.json": read("lib/shared.json"),
    "README.md": README, "SECURITY.md": read("SECURITY.md"), "CONTRIBUTING.md": read("CONTRIBUTING.md"),
  };
  const hits = Object.entries(texts).filter(([, t]) => /npx\s+(-y\s+)?custosa/.test(t)).map(([k]) => k);
  assert.deepEqual(hits, []);
});

test("the README says another program named custosa on the PATH clashes, and that setup stops on it", () => {
  assert.match(README, /another program named `custosa`/);
});

test("the docs' Node.js floor is lib/version.mjs's MIN_NODE", () => {
  const floor = MIN_NODE.join(".");
  assert.match(README, new RegExp(`Node\\.js ${floor.replace(".", "\\.")} or later`));
  assert.match(read("CONTRIBUTING.md"), new RegExp(`Node ${floor.replace(".", "\\.")} or\\s+later`));
  assert.equal(JSON.parse(read("package.json")).engines.node, `>=${floor}`);
});

test("no reference skill ships: nothing installs or reads it, and a result's reference part carries each practice's dated sources", () => {
  const pkg = JSON.parse(read("package.json"));
  assert.ok(!pkg.files.includes("skills"), "package.json files lists skills");
  assert.ok(!existsSync(top("skills")), "skills/ is still in the tree");
  assert.ok(!existsSync(top("scripts/sync-reference.mjs")), "scripts/sync-reference.mjs is still in the tree");
});

test("the README names the state folder the inspector keeps its files in, and not the old one in the project", () => {
  const home = "/home/dev";
  const folder = stateRoot({ env: {}, home, platform: "linux" }).replace(home, "~");
  const section = README.split("## What the inspector writes")[1].split("\n## ")[0];
  assert.ok(section.includes(`\`${folder}/`), `the section names ${folder}`);
  assert.match(section, /XDG_STATE_HOME/);
  assert.match(section, /%LOCALAPPDATA%\\custosa/);
  // The old folder may be named only as where earlier versions kept these files
  const rest = README.replace(/Earlier versions kept some of these in the project, in `\.custosa\/local`\./, "");
  assert.doesNotMatch(rest, /\.custosa\/local/, "nothing is written in .custosa/local since CL9");
  for (const file of ["concerns.json", "withheld.jsonl", "sessions.json", "proofs.json", "reports/"]) {
    assert.ok(section.includes(`\`${file}\``), `the section names ${file}`);
  }
});
