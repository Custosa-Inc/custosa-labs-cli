/* The command line: options, finding and running the assistants' own commands, and the prompts. */
import { spawnSync } from "node:child_process";
import { accessSync, constants, statSync } from "node:fs";
import { homedir } from "node:os";
import { delimiter, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline/promises";
import { Writable } from "node:stream";
import { CLIENTS } from "./clients.mjs";
import { main } from "./setup.mjs";
import { ENVIRONMENTS, saidProblem } from "./inspector/environment.mjs";
import { VERSION as version } from "./version.mjs";

const CLIENT_IDS = CLIENTS.map((c) => c.id).join(", ");
const usage = `Usage: custosa [setup|remove] [options]
       custosa database --dbname <name> [--dry-run]
       custosa login | logout
       custosa doctor [--offline]
       custosa inspect --document <folder>

  setup     Add PHI Schema Check to the AI assistants on this computer (the default)
  remove    Take it out again
  database  Make the read-only role on a database on this computer, after one yes, and save its entry (--help for more)
  login     Sign this computer in (a code to enter in your browser)
  logout    Delete the sign-in here, and revoke it on the server where the evaluator offers that
  doctor    Check this computer's setup (--offline skips the evaluator)
  inspect   --document prints the fact document for a folder, built here (no sign-in, nothing sent)

Options, for setup and remove:
  --client <ids>     Only these, comma separated: ${CLIENT_IDS}
  --environment <e>  Mark what this project's database entry points at: ${ENVIRONMENTS.join(", ")}
  --said <words>     Your own words for that mark, when your assistant runs setup for you
  --yes, -y          Don't ask before changing anything
  --dry-run          Show what would change, change nothing
  --help, -h         Show this help
  --version, -v      Show the version

Guide: https://custosa.com/labs/setup`;

export function parse(argv) {
  const options = { mode: "setup", yes: false, dryRun: false, clients: null, environment: null, said: null };
  const args = [...argv];
  // `name` or `name=value`: whether arg is that option, and its value (after =, else the next argument)
  const named = (arg, name) => arg === name || arg.startsWith(`${name}=`);
  const valueOf = (arg, name) => (arg === name ? args.shift() : arg.slice(name.length + 1));
  if (args[0] && !args[0].startsWith("-")) {
    const mode = args.shift();
    if (!["setup", "remove"].includes(mode)) throw new Error(`Unknown command "${mode}".`);
    options.mode = mode;
  }
  while (args.length) {
    const arg = args.shift();
    if (arg === "--yes" || arg === "-y") options.yes = true;
    else if (arg === "--dry-run") options.dryRun = true;
    else if (arg === "--help" || arg === "-h") options.help = true;
    else if (arg === "--version" || arg === "-v") options.version = true;
    else if (named(arg, "--environment")) {
      const value = valueOf(arg, "--environment");
      if (!ENVIRONMENTS.includes(value)) throw new Error(`Unknown environment "${value ?? ""}". Choose from: ${ENVIRONMENTS.join(", ")}.`);
      options.environment = value;
    } else if (named(arg, "--said")) {
      options.said = valueOf(arg, "--said") ?? "";
    } else if (named(arg, "--client")) {
      const value = valueOf(arg, "--client");
      const ids = (value || "").split(",").map((v) => v.trim()).filter(Boolean);
      const unknown = ids.filter((id) => !CLIENTS.some((c) => c.id === id));
      if (!ids.length || unknown.length) throw new Error(`Unknown assistant "${unknown[0] ?? ""}". Choose from: ${CLIENT_IDS}.`);
      options.clients = ids;
    } else throw new Error(`Unknown option "${arg}".`);
  }
  // remove marks no environment: refused, never ignored.
  if (options.mode === "remove" && options.environment !== null) throw new Error("--environment goes with setup, not remove.");
  if (options.mode === "remove" && options.said !== null) throw new Error("--said goes with setup, not remove.");
  // T29 FR3: the words are checked here, before anything changes, and again where the mark is saved
  if (options.said !== null && options.environment === null) throw new Error("--said goes with --environment: the person's words for the environment they name.");
  if (options.said !== null && saidProblem(options.environment, options.said)) throw new Error(saidProblem(options.environment, options.said));
  return options;
}

/* Quote one argument for cmd.exe, which runs the .cmd launchers npm installs on Windows. */
export function winQuote(arg) {
  if (arg && !/[\s"]/.test(arg)) return arg;
  return `"${arg.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, "$1$1")}"`;
}

export function which(command) {
  const exts = process.platform === "win32" ? (process.env.PATHEXT || ".EXE;.CMD;.BAT").split(";") : [""];
  for (const dir of (process.env.PATH || "").split(delimiter).filter(Boolean)) {
    for (const ext of exts) {
      const file = join(dir, command + ext.toLowerCase());
      try {
        if (!statSync(file).isFile()) continue;
        if (process.platform !== "win32") accessSync(file, constants.X_OK);
        return file;
      } catch { /* not here */ }
    }
  }
  return null;
}

/* A command that gets the terminal (custosa login): no readline is open while it runs (each question has its own,
   closed again before it returns), so the terminal is back in its normal mode and Ctrl-C reaches the child as a
   signal. Setup ignores that one Ctrl-C itself, so the person stops the sign-in, not the whole setup. */
export function run(command, args, { interactive = false } = {}) {
  const file = which(command) || command;
  const ignore = () => {};
  if (interactive) {
    if (process.stdin.isTTY && process.stdin.isRaw) process.stdin.setRawMode(false);
    process.on("SIGINT", ignore);
  }
  try { return runFile(file, args, interactive); }
  finally { if (interactive) setImmediate(() => process.off("SIGINT", ignore)); }
}

function runFile(file, args, interactive) {
  const viaShell = process.platform === "win32" && /\.(cmd|bat)$/i.test(file);
  const result = spawnSync(viaShell ? winQuote(file) : file, viaShell ? args.map(winQuote) : args, {
    stdio: interactive ? "inherit" : ["ignore", "pipe", "pipe"],
    encoding: "utf8",
    shell: viaShell,
    timeout: interactive ? undefined : 30_000,
  });
  return { status: result.status ?? 1, stdout: result.stdout ?? "" };
}

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code) => (text) => (color ? `\x1b[${code}m${text}\x1b[0m` : text);
const style = { bold: paint(1), dim: paint(2), green: paint(32), red: paint(31), yellow: paint(33) };

/* What the setup and database code gets of this computer: its folders, environment, commands and terminal. */
function terminal({ dryRun }) {
  const interactive = Boolean(process.stdin.isTTY && process.stdout.isTTY);
  /* one readline per question, closed before the answer returns, so the terminal is never left in raw mode */
  const question = async (text) => {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    try { return await rl.question(text); } finally { rl.close(); }
  };
  /* the same, with null when the question is left by Ctrl-C or Ctrl-D; hidden: what is typed isn't shown */
  const answered = async (text, { hidden = false } = {}) => {
    const output = hidden ? new Writable({ write: (chunk, encoding, done) => done() }) : process.stdout;
    if (hidden) process.stdout.write(text);
    const rl = createInterface({ input: process.stdin, output, terminal: true, historySize: 0 });
    try {
      return await new Promise((ok) => {
        rl.once("close", () => ok(null));
        rl.question(hidden ? "" : text).then(ok, () => ok(null));
      });
    } finally { rl.close(); if (hidden) process.stdout.write("\n"); }
  };
  const out = (line = "") => console.log(line);
  return {
    home: homedir(), platform: process.platform, env: process.env, which, run, interactive, dryRun, style,
    // the project setup runs in: its database entry is named and marked there (T29 CL2), and Claude Code's local scope
    cwd: process.cwd(),
    // this package's own command line, for `custosa login` (the sign-in runs in its own process, never inside setup)
    self: [process.execPath, fileURLToPath(new URL("../bin/custosa.mjs", import.meta.url))],
    out,
    answered,
    async ask(q) { const answer = (await question(`${q} ${style.dim("[Y/n]")} `)).trim().toLowerCase(); return answer === "" || answer === "y" || answer === "yes"; },
    /* free text, trimmed (for a typed confirmation) */
    async input(q) { return (await question(`${q} `)).trim(); },
    /* one of `choices`, by name, first letters or number; Enter takes `fallback`; null after three answers it can't read */
    async choose(q, choices, fallback) {
      out(q);
      choices.forEach((c, i) => out(`  ${i + 1}. ${c}${c === fallback ? style.dim(" (Enter)") : ""}`));
      for (let tries = 0; tries < 3; tries++) {
        const answer = (await question(`${style.dim(">")} `)).trim().toLowerCase();
        if (!answer) return fallback;
        const picked = choices[Number(answer) - 1] ?? choices.find((c) => c.startsWith(answer));
        if (picked) return picked;
      }
      return null;
    },
  };
}

export async function start(argv) {
  if (argv[0] === "database") {
    const database = await import("./database.mjs"); // loads pg, which setup doesn't need
    return database.start(argv.slice(1), terminal({ dryRun: false }));
  }
  let options;
  try { options = parse(argv); }
  catch (error) { console.error(`${error.message}\n\n${usage}`); return 2; }
  if (options.help) { console.log(usage); return 0; }
  if (options.version) { console.log(version); return 0; }

  return main(options.mode, options, terminal({ dryRun: options.dryRun }));
}
