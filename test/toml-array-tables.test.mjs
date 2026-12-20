/* T29 A1 CH-C26-1: an array-of-tables header ([[projects]], which Codex writes for trusted folders) starts its own
   block in toml.mjs. Before the fix it joined the table above it, so with our [mcp_servers.<name>] table just above a
   [[projects]] entry: codexRemove deleted the entry, codexServer read its url as ours (foreign), codexSetCommand fresh
   dropped it, and codexEnsureTimeouts wrote our timeouts into it. Every case here also checks that the text outside our
   table comes back byte for byte. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { codexEnsureTimeouts, codexRemove, codexServer, codexSetCommand } from "../lib/toml.mjs";

const NAME = "custosa";
const OURS = `[mcp_servers.${NAME}]\ncommand = "npx"\nargs = ["-y", "custosa"]\n\n`;
const PROJECTS = `[[projects]]\npath = "/home/me/app"\nurl = "u"\ntrust_level = "trusted"\n`;
const TIMEOUTS = "startup_timeout_sec = 60\ntool_timeout_sec = 300\n";
const NEW = `[mcp_servers.${NAME}]\ncommand = "node"\nargs = ["/opt/custosa/bin/custosa.mjs", "inspect", "--stdio"]\n${TIMEOUTS}`;
const NEW_ARGS = ["node", ["/opt/custosa/bin/custosa.mjs", "inspect", "--stdio"]];

/* [[projects]] after our table, before it, and on both sides; with a root key and another table around them. */
const LAYOUTS = [
  { name: "projects after", before: "", after: PROJECTS },
  { name: "root key, projects after", before: 'model = "o3"\n\n', after: PROJECTS },
  { name: "projects after, then a table", before: "", after: `${PROJECTS}\n[history]\npersistence = "none"\n` },
  { name: "two projects after", before: "", after: `${PROJECTS}\n${PROJECTS.replace("/home/me/app", "/srv/x")}` },
  { name: "projects before", before: `${PROJECTS}\n`, after: "" },
  { name: "projects before and after", before: `${PROJECTS}\n`, after: PROJECTS.replace("/home/me/app", "/srv/y") },
];

const eol = (s, crlf) => (crlf ? s.replace(/\n/g, "\r\n") : s);

/* out must be: `before` (its trailing blank lines may go), then only blank lines and `middle`, then `after` byte for
   byte. So nothing outside our table changes; only the blank lines at its edges may. */
function only(out, { before, after, middle }, crlf) {
  const nl = crlf ? "\r\n" : "\n";
  const head = eol(before, crlf).replace(/(\r?\n)+$/, "") + (before ? nl : "");
  const tail = eol(after, crlf);
  assert.ok(out.startsWith(head), `the text before our table changed:\n${JSON.stringify(out)}`);
  assert.ok(out.endsWith(tail), `the text after our table changed:\n${JSON.stringify(out)}`);
  assert.ok(out.length >= head.length + tail.length, JSON.stringify(out));
  const ours = out.slice(head.length, out.length - tail.length);
  assert.equal(ours.replace(/^(\r?\n)+|(\r?\n)+$/g, ""), eol(middle, crlf).replace(/(\r?\n)+$/, ""));
}

for (const crlf of [false, true]) {
  for (const { name, before, after } of LAYOUTS) {
    const label = `${name}${crlf ? " (CRLF)" : ""}`;
    const text = eol(before + OURS + after, crlf);

    test(`toml [[...]]: codexServer reads only our table (${label})`, () => {
      assert.deepEqual(codexServer(text, NAME), { found: true, command: "npx", args: ["-y", "custosa"] });
    });

    test(`toml [[...]]: codexRemove removes only our table (${label})`, () => {
      only(codexRemove(text, NAME), { before, after, middle: "" }, crlf);
    });

    test(`toml [[...]]: codexSetCommand, fresh or not, rewrites only our table (${label})`, () => {
      for (const fresh of [false, true]) {
        only(codexSetCommand(text, NAME, ...NEW_ARGS, { fresh }), { before, after, middle: NEW }, crlf);
      }
    });

    test(`toml [[...]]: codexEnsureTimeouts adds the timeouts inside our table only (${label})`, () => {
      only(codexEnsureTimeouts(text, NAME), { before, after, middle: `${OURS.replace(/\n+$/, "\n")}${TIMEOUTS}` }, crlf);
    });
  }
}

test("toml [[...]]: an array of tables under our name is not our table: left for a person, never edited", () => {
  const text = `${OURS}[[mcp_servers.${NAME}.extra]]\nk = 1\n`;
  assert.equal(codexServer(text, NAME).other, true);
  const arrayOnly = `[[mcp_servers.${NAME}]]\ncommand = "npx"\n`;
  assert.equal(codexServer(arrayOnly, NAME).other, true);
  assert.equal(codexRemove(arrayOnly, NAME), arrayOnly);
  assert.equal(codexEnsureTimeouts(arrayOnly, NAME), arrayOnly);
  assert.equal(codexSetCommand(arrayOnly, NAME, ...NEW_ARGS, { fresh: true }), arrayOnly);
});
