/* T29 CL11 (R4-F13, E2E d14): the tool names are frozen for launch: seven, the last three added on purpose by the
 * findings database (query_findings, read_findings, answer_findings). A client's permission allowlist names a tool
 * by its name (Claude Code: mcp__<server>__<tool>), so a rename or a removal silently breaks every allowlist that
 * names it, as the get_result rename (T29 o2) did. tool.mjs exports TOOL_NAMES; this test pins it, so a tool is added,
 * renamed or removed only by changing that list and this test on purpose. No old name is answered (no back-compat in
 * the dev phase). The spawned inspector has an empty config folder: no sign-in, no network. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import * as tool from "../lib/inspector/tool.mjs";
import { toolsListResult } from "../lib/inspector/server.mjs";

const FROZEN = ["check_schema", "schema_guidance", "get_result", "record", "query_findings", "read_findings", "answer_findings"];
const WHY = "the tool names are frozen: a permission allowlist names each tool, so adding, renaming or removing one "
  + "breaks users' allowlists. Change TOOL_NAMES in lib/inspector/tool.mjs and this test only on purpose.";
const BIN = fileURLToPath(new URL("../bin/custosa.mjs", import.meta.url));
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));

test("T29 CL11: TOOL_NAMES is the frozen list, and every listed tool is in it, in order", () => {
  assert.ok(Array.isArray(tool.TOOL_NAMES) && Object.isFrozen(tool.TOOL_NAMES), "tool.mjs exports TOOL_NAMES, frozen");
  assert.deepEqual([...tool.TOOL_NAMES], FROZEN, WHY);
  assert.deepEqual(tool.TOOLS.map((t) => t.name), FROZEN, WHY);
  assert.deepEqual(toolsListResult().tools.map((t) => t.name), FROZEN, WHY);
});

test("T29 CL11: the running inspector lists exactly the frozen names and answers no old name", async () => {
  const cwd = temp("custosa-cl11-");
  mkdirSync(join(cwd, ".git"));
  const client = new Client({ name: "cl11-test", version: "0.0.0" }, { capabilities: {} });
  const transport = new StdioClientTransport({
    command: process.execPath, args: [BIN, "inspect", "--stdio"], cwd, stderr: "pipe",
    env: { CUSTOSA_CONFIG_DIR: temp("custosa-cl11-cfg-"), ANTHROPIC_API_KEY: "" },
  });
  await client.connect(transport);
  try {
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map((t) => t.name), FROZEN, WHY);
    // the name get_result replaced is refused as an unknown tool, not served as an alias
    const old = ["get_result", "page"].join("_");
    await assert.rejects(client.callTool({ name: old, arguments: { session: "ps_abcdefghijklmnopqrstuv", select: { state: "fail" } } }),
      (e) => e.code === -32602 && e.message.includes(`Unknown tool "${old}"`));
  } finally {
    await client.close();
  }
});
