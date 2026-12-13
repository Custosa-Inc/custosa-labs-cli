/* The assistants `custosa setup` knows, how to tell each is installed, and how to add or remove PHI Schema Check.
   Each gets the local inspector, a stdio MCP server started as `custosa inspect --stdio` (bin/custosa.mjs), the command
   `npm i -g custosa` installs. Where an assistant has its own command for this we use it; otherwise we edit its settings
   file (lib/files.mjs). An entry counts as set up only when it is exactly ours; any other entry under our name is
   outdated and updated. The steps match https://custosa.com/labs/setup. */
import { existsSync } from "node:fs";
import { join } from "node:path";
import { editJson, readSettings, readText, Unreadable, writeSafely } from "./files.mjs";
import { codexAdd, codexEnsureTimeouts, codexRemove, codexServer, codexSetCommand } from "./toml.mjs";
import { parseToml } from "./inspector/tomlparse.mjs";

import { SHARED } from "./shared.mjs";

export const NAME = SHARED.name;
/* The inspector's command, the same one bin/custosa.mjs answers and the setup page prints for adding it by hand. It
   starts the installed command directly, so a session never waits on a package download. The version is pinned by the
   install: setup needs the custosa command at its own version before it changes anything (setup.mjs). */
import { VERSION } from "./version.mjs";

export { VERSION };
export const INSPECT = Object.freeze(["custosa", "inspect", "--stdio"]);
/* On Windows npm installs custosa as a .cmd script that an assistant can't start directly, so the command runs through
   cmd /c (as Claude Code's and Cursor's own Windows instructions do). */
export const launch = (ctx) => (ctx.platform === "win32" ? ["cmd", "/c", ...INSPECT] : [...INSPECT]);
const stdio = (ctx) => { const [command, ...args] = launch(ctx); return { command, args }; };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
/* Our entry is the command and its args. Everything else on it is the person's (env, disabled, trust, alwaysAllow, cwd,
   envFile, or keys we don't know): kept when the entry is updated and never a reason to count it as different. A
   foreign entry under our name (one with an address, or a type other than stdio) is replaced by ours, keeping none of
   its keys. */
const isEntry = (v) => Boolean(v) && typeof v === "object" && !Array.isArray(v);
const foreign = (server) => ["url", "serverUrl", "httpUrl"].some((k) => k in server) || ("type" in server && server.type !== "stdio");
function isOurs(server, entry) {
  if (!isEntry(server) || foreign(server)) return false;
  return Object.entries(entry).every(([k, v]) => same(server[k], v));
}
function merged(server, entry) {
  if (!isEntry(server) || foreign(server)) return { ...entry };
  const kept = Object.fromEntries(Object.entries(server).filter(([k]) => !(k in entry)));
  return { ...entry, ...kept }; // kept holds no key of entry, so entry's keys come first and keep their values
}

export class CommandFailed extends Error {
  constructor(command, status) { super(`\`${command.join(" ")}\` exited with ${status}`); }
}

/* a command that changes something; a dry run only says what it would do */
function must(ctx, command, args, options) {
  if (ctx.dryRun) return { status: 0, stdout: "" };
  const result = ctx.run(command, args, options);
  if (result.status !== 0) throw new CommandFailed([command, ...args], result.status);
  return result;
}

/** A client configured through one JSON settings file with a top-level object of servers. */
function jsonFile({ path, group, entry }) {
  const current = (ctx) => readSettings(path(ctx))[group]?.[NAME];
  return {
    status(ctx) {
      const server = current(ctx);
      return !server ? "ready" : isOurs(server, entry(ctx)) ? "configured" : "outdated";
    },
    add(ctx) {
      const { backup } = editJson(path(ctx), (settings) => {
        if (settings[group] !== undefined && (!settings[group] || typeof settings[group] !== "object" || Array.isArray(settings[group]))) throw new Unreadable(path(ctx), `has an unexpected "${group}"`);
        const existing = settings[group]?.[NAME];
        const next = merged(existing, entry(ctx));
        if (same(existing, next)) return false;
        settings[group] = { ...settings[group], [NAME]: next };
      }, ctx);
      return { backup };
    },
    remove(ctx) {
      const { backup } = editJson(path(ctx), (settings) => {
        if (!settings[group]?.[NAME]) return false;
        delete settings[group][NAME];
      }, ctx);
      return { backup };
    },
  };
}

function vscodeSettings(ctx) {
  const base = ctx.platform === "darwin" ? join(ctx.home, "Library", "Application Support")
    : ctx.platform === "win32" ? (ctx.env.APPDATA || join(ctx.home, "AppData", "Roaming"))
    : (ctx.env.XDG_CONFIG_HOME || join(ctx.home, ".config"));
  return join(base, "Code", "User", "mcp.json");
}
const codexHome = (ctx) => ctx.env.CODEX_HOME || join(ctx.home, ".codex");
const codexConfig = (ctx) => join(codexHome(ctx), "config.toml");

const cursor = jsonFile({ path: (ctx) => join(ctx.home, ".cursor", "mcp.json"), group: "mcpServers", entry: stdio });
/* Antigravity and Antigravity CLI share ~/.gemini/config/mcp_config.json (antigravity.google/docs/mcp). Older
   Antigravity versions read ~/.gemini/antigravity/mcp_config.json, which is kept in step when it exists. */
const antigravityFile = (...dirs) => jsonFile({ path: (ctx) => join(ctx.home, ".gemini", ...dirs, "mcp_config.json"), group: "mcpServers", entry: stdio });
const antigravityShared = antigravityFile("config"), antigravityOlder = antigravityFile("antigravity");
const antigravityFiles = (ctx) => [antigravityShared, ...(existsSync(join(ctx.home, ".gemini", "antigravity", "mcp_config.json")) ? [antigravityOlder] : [])];
const eachFile = (ctx, action) => ({ backup: antigravityFiles(ctx).map((f) => f[action](ctx).backup).filter(Boolean).join(", ") || null });
const vscodeFile = jsonFile({ path: vscodeSettings, group: "servers", entry: (ctx) => ({ type: "stdio", ...stdio(ctx) }) });
/* Gemini CLI's user settings, edited directly */
const geminiFile = jsonFile({ path: (ctx) => join(ctx.home, ".gemini", "settings.json"), group: "mcpServers", entry: stdio });

/* `claude mcp get` prints the entry's Command and Args lines; only exactly ours counts as set up. */
function claudeEntryIsOurs(stdout, ctx) {
  const shown = printed(stdout);
  const [command, ...args] = launch(ctx);
  return shown.command === command && shown.args === args.join(" ");
}
/* The Command and Args lines `claude mcp get` printed (the first of each). */
function printed(stdout) {
  const lines = String(stdout || "").split("\n");
  const field = (name) => lines.map((l) => l.match(new RegExp(`^\\s*${name}:\\s*(.*?)\\s*$`))).find(Boolean)?.[1];
  return { command: field("Command"), args: field("Args") };
}
/* The scope `claude mcp get` reports for the entry it shows (the one in effect): "Scope: User config ...", "Local config
   ...", "Project config ...". null when it says none we know. */
function claudeScope(stdout) {
  const m = String(stdout || "").match(/^\s*Scope:\s*(User|Local|Project)\b/im);
  return m ? m[1].toLowerCase() : null;
}
/* Setup writes and removes only the user-scope entry. An entry in another scope (the project's shared .mcp.json, or a
   local one for this project) is the person's to remove: setup names the command and changes nothing. */
function claudeUserScope(ctx, mode) {
  const found = ctx.run("claude", ["mcp", "get", NAME]);
  if (found.status !== 0) return false;
  const scope = claudeScope(found.stdout);
  if (scope === "user") return true;
  throw new Error(`Claude Code has ${mode === "setup" ? "an older" : "a"} ${NAME} entry in its ${scope ?? "unknown"} scope. `
    + `Run claude mcp remove ${NAME} --scope ${scope ?? "<user|local|project>"}${mode === "setup" ? ", then custosa setup" : ""}.`);
}

export const CLIENTS = [
  {
    id: "claude-code",
    label: "Claude Code",
    installed: (ctx) => Boolean(ctx.which("claude")),
    status(ctx) {
      const found = ctx.run("claude", ["mcp", "get", NAME]);
      if (found.status !== 0) return "ready";
      return claudeEntryIsOurs(found.stdout, ctx) ? "configured" : "outdated";
    },
    add(ctx, status) {
      if (status === "outdated" && claudeUserScope(ctx, "setup")) must(ctx, "claude", ["mcp", "remove", NAME, "--scope", "user"]);
      must(ctx, "claude", ["mcp", "add", "--scope", "user", NAME, "--", ...launch(ctx)]);
      return {};
    },
    remove(ctx) {
      if (claudeUserScope(ctx, "remove")) must(ctx, "claude", ["mcp", "remove", NAME, "--scope", "user"]);
      return {};
    },
  },
  {
    id: "codex",
    label: "Codex",
    note: "covers the Codex app, CLI and IDE extension",
    installed: (ctx) => Boolean(ctx.which("codex")) || existsSync(codexHome(ctx)),
    status(ctx) {
      const text = readText(codexConfig(ctx));
      // A file that isn't valid TOML is left exactly as it is, and the person gets the manual steps: an entry
      // appended to it could be swallowed by what is broken (an unclosed string or table header).
      if (text) { try { parseToml(text); } catch { throw new Unreadable(codexConfig(ctx), "isn’t valid TOML, so it was left as it is"); } }
      const server = codexServer(text, NAME);
      if (server.rootServers) throw new Unreadable(codexConfig(ctx), "writes mcp_servers as an inline table or dotted keys, so a table for PHI Schema Check can’t be added safely; it was left as it is");
      if (server.other) throw new Unreadable(codexConfig(ctx), `lists ${NAME} in a form this tool doesn’t edit`);
      const [command, ...args] = launch(ctx);
      return !server.found ? "ready" : !server.foreign && server.command === command && same(server.args, args) ? "configured" : "outdated";
    },
    add(ctx, status) {
      // An outdated entry (another version, say) is edited in place in config.toml, never removed
      // and added again: its env table, timeouts and other keys stay as the person set them.
      if (ctx.which("codex") && status !== "outdated") {
        must(ctx, "codex", ["mcp", "add", NAME, "--", ...launch(ctx)]);
        // codex mcp add has no option for timeouts: add ours to the table it wrote (CODEX_TIMEOUTS)
        if (!ctx.dryRun) {
          const file = codexConfig(ctx), text = readText(file);
          const next = codexEnsureTimeouts(text, NAME);
          if (text && next !== text) writeSafely(file, next, ctx);
        }
        return {};
      }
      const file = codexConfig(ctx), text = readText(file);
      const { command, args } = stdio(ctx);
      const next = status === "outdated" ? codexSetCommand(text, NAME, command, args, { fresh: codexServer(text, NAME).foreign }) : codexAdd(text, NAME, command, args);
      return { backup: ctx.dryRun ? null : writeSafely(file, next, ctx) };
    },
    remove(ctx) {
      if (ctx.which("codex")) { must(ctx, "codex", ["mcp", "remove", NAME]); return {}; }
      const file = codexConfig(ctx);
      return { backup: ctx.dryRun ? null : writeSafely(file, codexRemove(readText(file), NAME), ctx) };
    },
  },
  {
    id: "cursor",
    label: "Cursor",
    installed: (ctx) => Boolean(ctx.which("cursor")) || existsSync(join(ctx.home, ".cursor")),
    ...cursor,
  },
  {
    id: "vscode",
    label: "VS Code",
    installed: (ctx) => Boolean(ctx.which("code")) || existsSync(vscodeSettings(ctx)),
    status: vscodeFile.status,
    add(ctx, status) {
      // VS Code's own command when it's on the PATH; it also tidies up a file we couldn't edit
      if (ctx.which("code") && status !== "outdated") { must(ctx, "code", ["--add-mcp", JSON.stringify({ name: NAME, type: "stdio", ...stdio(ctx) })]); return {}; }
      return vscodeFile.add(ctx);
    },
    remove: vscodeFile.remove,
  },
  {
    id: "antigravity",
    label: "Antigravity",
    note: "covers Antigravity and Antigravity CLI",
    installed: (ctx) => Boolean(ctx.which("agy")) || ["config", "antigravity"].some((d) => existsSync(join(ctx.home, ".gemini", d))),
    status(ctx) {
      const states = antigravityFiles(ctx).map((f) => f.status(ctx));
      return states.includes("outdated") ? "outdated" : states.includes("ready") ? "ready" : "configured";
    },
    add: (ctx) => eachFile(ctx, "add"),
    remove: (ctx) => eachFile(ctx, "remove"),
  },
  /* Gemini CLI now only serves company and API-key plans (Google moved people to Antigravity CLI in 2026) */
  {
    id: "gemini-cli",
    label: "Gemini CLI",
    installed: (ctx) => Boolean(ctx.which("gemini")),
    ...geminiFile,
  },
];
