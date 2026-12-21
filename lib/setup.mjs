/* `custosa setup` and `custosa remove`: find the assistants on this computer, say what will change, ask, then do it.
   Nothing is sent to Custosa from here. Signing in is `custosa login` (bin/custosa.mjs, the device sign-in), run as its
   own process in this terminal, and it saves the token. Setup writes no token and prints none; it only asks the sign-in reader
   whether a usable sign-in is there. */
import { readToken } from "./inspector/auth.mjs";
import { evaluatorUrl, issuedBy } from "./inspector/client.mjs";
import { defaultConfigDir } from "./inspector/secrets.mjs";
import { closeSync, constants, existsSync, lstatSync, mkdirSync, openSync, writeSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { CLIENTS } from "./clients.mjs";
import { ENVIRONMENTS, MARK_WITH_WORDS, projectEntry, readEnvironment, saidProblem, writeEnvironment } from "./inspector/environment.mjs";
import { BINDING_DIR, BINDING_ENV, BINDING_FILE, BINDING_PATH, bindingFor, projectServiceName } from "./inspector/binding.mjs";
import { PgServiceError, parseServiceEntry, readServiceFile, serviceFilePath } from "./inspector/pgservice.mjs";
import { Unreadable } from "./files.mjs";
import { SHARED } from "./shared.mjs";
import { VERSION, tilde } from "./version.mjs";

/* The prompt, the credit step and the price come from shared.json, the same source as https://custosa.com/labs/setup */
const GUIDE = SHARED.guide;
const TRY = SHARED.tryPrompt;
const P = SHARED.price;

const LOGIN = "custosa login";
/* Assistants start the installed custosa command (clients.mjs INSPECT), so setup needs it on the PATH at its own
   version. Otherwise it changes nothing and prints one line: what it found and the exact command to run. */
const INSTALL = `npm i -g custosa@${VERSION}`;
function installedProblem(ctx) {
  if (!ctx.which("custosa")) return "The custosa command isn’t installed.";
  const result = ctx.run("custosa", ["--version"]);
  const found = result.status === 0 ? String(result.stdout || "").trim() : "";
  if (found === VERSION) return null;
  return found ? `The custosa command is version ${found}, not ${VERSION}.` : "The custosa command didn’t say its version.";
}
/* where `custosa login` keeps the sign-in: $CUSTOSA_CONFIG_DIR, else ~/.config/custosa (inspector/secrets.mjs) */
export const configDir = (ctx) => defaultConfigDir({ env: ctx.env, home: ctx.home });
/* Signed in means the sign-in reader accepts the saved sign-in and it was made for the evaluator now configured; a refused
   sign-in, or one for another address, counts as not signed in. The token itself stays inside readToken. */
function signedIn(ctx) {
  const where = { configDir: configDir(ctx) };
  const t = readToken(where);
  if (!t.token) return false;
  const url = evaluatorUrl({ env: ctx.env, ...where });
  return !url.problem && issuedBy(url, t.host);
}
/* the exit status custosa login uses when the evaluator's sign-in page isn't one this inspector shows yet */
export const LOGIN_NOT_AVAILABLE = 3;

const list = (labels) => labels.length < 2 ? labels.join("") : `${labels.slice(0, -1).join(", ")} and ${labels.at(-1)}`;

function survey(ctx, clients) {
  return clients.map((client) => {
    if (!client.installed(ctx)) return { client, state: "missing" };
    try {
      const st = client.status(ctx);
      return typeof st === "string" ? { client, state: st } : { client, ...st };
    }
    catch (error) { return { client, state: "manual", why: error instanceof Unreadable ? error.message : `couldn’t check: ${error.message}` }; }
  });
}

function describe(found, mode) {
  const text = {
    missing: "not found",
    ready: mode === "setup" ? "found" : "not set up",
    configured: mode === "setup" ? "already set up" : "set up",
    outdated: mode === "setup" ? "set up with a different command, will update it" : "set up (with a different command)",
  };
  return found.state === "manual" ? found.why : found.detail ?? text[found.state];
}

export async function main(mode, { clients: only, yes = false, environment = null, said = null }, ctx) {
  const { out, style: s } = ctx;
  const clients = only ? CLIENTS.filter((c) => only.includes(c.id)) : CLIENTS;
  out(`\n${s.bold("PHI Schema Check")}${s.dim(", a Custosa Labs project")}\n`);
  if (mode === "setup") {
    const problem = installedProblem(ctx);
    if (problem) { out(`${problem} Run ${INSTALL}, then custosa setup.\n`); return 1; }
  }
  out(s.dim(mode === "setup" ? "Looking for AI assistants on this computer.\n" : "Looking for PHI Schema Check in your assistants.\n"));

  const found = survey(ctx, clients);
  const width = Math.max(...found.map((f) => f.client.label.length)) + 3;
  for (const f of found) {
    const mark = f.state === "missing" ? s.dim("·") : f.state === "manual" ? s.yellow("!") : s.green("✓");
    out(`  ${mark} ${f.client.label.padEnd(width)}${f.state === "missing" ? s.dim(describe(f, mode)) : describe(f, mode)}`);
  }
  out("");

  const todo = found.filter((f) => (mode === "setup" ? ["ready", "outdated"] : ["configured", "outdated"]).includes(f.state));
  const manual = found.filter((f) => f.state === "manual");
  const configured = found.filter((f) => f.state === "configured");

  if (!todo.length) {
    for (const f of manual) out(`Set up ${f.client.label} by hand: ${GUIDE}?assistant=${f.client.id}\n`);
    if (mode === "remove") out("Nothing to remove.\n");
    else if (configured.length || !manual.length) {
      // T29-P1-C621 (C-5): with no assistant found, the steps that need none still run (sign-in, the environment mark,
      // the database SQL), for a person who adds the entry by hand, and --environment is never dropped silently.
      if (!configured.length) out(`No supported assistants found. To add PHI Schema Check to another tool by hand, follow ${GUIDE}\n`);
      if (!(await finish(ctx, { yes, environment, said, steps: true }))) return 1;
    }
    return manual.length ? 1 : 0;
  }

  const names = list(todo.map((f) => f.client.label));
  const question = mode === "setup" ? `Add PHI Schema Check to ${names}?` : `Remove PHI Schema Check from ${names}?`;
  if (ctx.dryRun) out(s.dim("Dry run, so nothing changes."));
  else if (!yes) {
    if (!ctx.interactive) { out(`${question} Run again with --yes to make the change.\n`); return 1; }
    if (!(await ctx.ask(question))) { out("Nothing changed.\n"); return 0; }
  }

  const done = [];
  let failed = manual.length;
  for (const f of todo) {
    try {
      const result = mode === "setup" ? await f.client.add(ctx, f.state) : await f.client.remove(ctx);
      const verb = ctx.dryRun ? (mode === "setup" ? (f.state === "outdated" ? "would be updated" : "would be added") : "would be removed") : mode === "setup" ? (f.state === "outdated" ? "updated" : "added") : "removed";
      out(`  ${s.green("✓")} ${f.client.label.padEnd(width)}${verb}${f.client.note && mode === "setup" ? s.dim(` (${f.client.note})`) : ""}`);
      if (result.note) out(s.dim(`    ${" ".repeat(width)}${result.note}`));
      if (result.backup) out(s.dim(`    ${" ".repeat(width)}previous file saved as ${tilde(result.backup, ctx.home)}`));
      done.push({ client: f.client });
    } catch (error) {
      failed++;
      out(`  ${s.red("✗")} ${f.client.label.padEnd(width)}${error.message}`);
      out(`    ${" ".repeat(width)}${mode === "setup" ? `Set it up by hand: ${GUIDE}?assistant=${f.client.id}` : "Remove it in the assistant’s settings."}`);
    }
  }
  for (const f of manual) out(`  ${s.yellow("!")} ${f.client.label.padEnd(width)}Set it up by hand: ${GUIDE}?assistant=${f.client.id}`);
  out("");

  if (mode === "setup" && !ctx.dryRun && (done.length || configured.length)) {
    if (!(await finish(ctx, { yes, environment, said, steps: true }))) failed++;
  } else if (mode === "setup" && ctx.dryRun && !(await finish(ctx, { yes, environment, said, steps: false }))) failed++;
  if (mode === "remove" && !ctx.dryRun && signedIn(ctx)) out(s.dim(`This computer is still signed in. To remove the sign-in too, run custosa logout.\n`));
  return failed ? 1 : 0;
}

/* The steps after the assistants, in this order (T29 C918, P5 cold check C73 low 18): the project's database entry name,
   the database steps (role SQL and the entry to add), the environment mark, then the sign-in, then credit and the try
   prompt. The database steps come before the mark, so a person at the terminal can add the entry while setup waits and
   mark it in the same run, and both come before the sign-in, which waits on the browser and may be left waiting.
   A dry run prints the same database steps and says what the sign-in would do; steps false (a dry run with assistants
   to add) leaves out only the credit and the try prompt. Returns false when the mark refused. */
async function finish(ctx, { yes, environment, said, steps }) {
  const bound = await bindProject(ctx, yes);
  databaseGuide(ctx);
  const marked = await markEnvironment(ctx, bound, environment, yes, said);
  await signIn(ctx, yes);
  if (steps) nextSteps(ctx);
  return marked;
}

/* The sign-in, once per computer: `custosa login` in this terminal, while the person is here. It shows a code and
   the address to enter it at, waits for the approval and saves the token itself. Without a terminal, or when
   the person says not now, setup says how to do it later. */
async function signIn(ctx, yes) {
  const { out, style: s } = ctx;
  if (signedIn(ctx)) { out(s.dim(`Signed in on this computer already. To sign in anew, run ${LOGIN}.\n`)); return true; }
  const later = () => { out(`${s.bold("Sign in")}  Run ${LOGIN} in a terminal, then sign in to Custosa in your browser, or create an account.\n`); return false; };
  if (!ctx.interactive) return later();
  if (ctx.dryRun) { out(`  ${s.green("✓")} Sign-in would ${yes ? "" : "ask you, then "}run ${LOGIN} (a code to enter in your browser)\n`); return false; }
  if (!yes && !(await ctx.ask("Sign in to PHI Schema Check now? It gives you a code to enter in your browser."))) return later();
  out("");
  const status = ctx.run(ctx.self[0], [...ctx.self.slice(1), "login"], { interactive: true }).status;
  out("");
  if (status === LOGIN_NOT_AVAILABLE) { out(`${s.bold("Sign in")}  PHI Schema Check sign-in isn’t available yet. Try again later with ${LOGIN}.\n`); return false; }
  return status === 0 || later();
}

/* The project setup runs in (T29 CL2): the git root at or above the folder it was started in (ctx.cwd), never the home
   folder or a folder above it. null with no ctx.cwd or no git root: then nothing is bound and nothing is marked. */
function projectDir(ctx) {
  if (!ctx.cwd) return null;
  const home = resolve(ctx.home);
  for (let dir = resolve(ctx.cwd); ; dir = dirname(dir)) {
    if (dir === home || home.startsWith(dir.endsWith("/") ? dir : `${dir}/`)) return null;
    if (existsSync(join(dir, ".git"))) return dir;
    if (dirname(dir) === dir) return null;
  }
}

/* Each project names its own database entry (binding.mjs), so one app is never judged against another's database.
   Setup names it for the project it runs in, when it names none yet: .custosa/config.json {"pg_service":
   "phisc_<folder name>"}, written only with --yes or a yes at the terminal, and never over an existing file. Returns
   {project, binding} with binding as bindingFor reads it after this step (or as it would be, in a dry run). */
async function bindProject(ctx, yes) {
  const { out, style: s } = ctx;
  const project = projectDir(ctx);
  if (!project) {
    out(`${s.bold("Database entry")}  Run setup in your project's folder to name the database entry it reads (${BINDING_PATH}). Until then it reads no database.\n`);
    return { project: null, binding: { missing: true } };
  }
  const binding = bindingFor(project, { env: ctx.env });
  if (binding.problem) { out(`${s.bold("Database entry")}  ${binding.problem}. Fix it, then run setup again.\n`); return { project, binding }; }
  if (binding.service) {
    out(`${s.bold("Database entry")}  This project reads the [${binding.service}] entry (from ${binding.from === "env" ? BINDING_ENV : BINDING_PATH}).\n`);
    return { project, binding };
  }
  const name = projectServiceName(project);
  const file = join(project, BINDING_DIR, BINDING_FILE);
  if (ctx.dryRun) { out(`  ${s.green("✓")} This project would read the [${name}] entry (${BINDING_PATH})\n`); return { project, binding: { service: name, from: "project" } }; }
  const later = () => {
    out(`${s.bold("Database entry")}  None named. To have this project read the [${name}] entry, put {"pg_service": "${name}"} in ${file}, or run setup again with --yes.\n`);
    return { project, binding };
  };
  if (!yes && !(ctx.interactive && await ctx.ask(`Have this project read its own database entry, [${name}]? It writes ${BINDING_PATH} (commit it, so teammates use the same name).`))) return later();
  try {
    const dir = join(project, BINDING_DIR);
    if (existsSync(dir) && lstatSync(dir).isSymbolicLink()) throw new Error(`${BINDING_DIR} is a symbolic link`);
    mkdirSync(dir, { recursive: true });
    const fd = openSync(file, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o644);
    try { writeSync(fd, `${JSON.stringify({ pg_service: name })}\n`); } finally { closeSync(fd); }
  } catch (error) { out(`  ${s.red("✗")} Couldn't write ${file}: ${error.code ?? error.message}.`); return later(); }
  out(`${s.bold("Database entry")}  This project reads the [${name}] entry ${s.dim(`(saved in ${BINDING_PATH}; commit it)`)}\n`);
  return { project, binding: bindingFor(project, { env: ctx.env }) };
}

/* The environment mark (evaluator_api.md 1.4, source "setup"): what this project's database entry points at. It is
   the only way to earn a production readiness score, so it is the person's own statement, never the assistant's alone:
   picked at the terminal prompt, or, when an assistant runs setup for them (T29 FR3, T29-P1-C666's one consent), their
   own words passed as --said, which must name the value and are kept with the mark. Saved by inspector/environment.mjs
   in the config folder (environment.json, 0600), where the inspector reads it, keyed by the entry's target and the
   project (T29 CL2), so it is never read for another project. */
const ENV_WHY = "Results are judged against this mark, and the evaluator treats production as your own statement that the entry is your production database.";
const ENV_LATER = 'run custosa setup in a terminal in your project\'s folder, or tell your assistant in your own words which one it is (it passes them as --environment <e> --said "<your words>")';
/* The mark is asked at the terminal (no local check can tell a person from a pseudo-terminal, so the evaluator treats it
   as the person's own statement): --environment only saves the question, and production is typed out in full. Words
   given with --said stand in for the prompts, in a terminal or not; without a terminal, --environment needs them. With
   no entry for this project there is nothing to mark, with words or without. Returns false when it refused. */
async function markEnvironment(ctx, { project, binding }, chosen, yes, said = null) {
  const { out, style: s } = ctx;
  const where = { configDir: configDir(ctx) };
  const current = readEnvironment(where);
  if (current.refused) out(`  ${s.yellow("!")} The saved environment marks can’t be used: ${current.refused}.`);
  const name = binding.service ?? null;
  let entry = project && name && !ctx.dryRun ? projectEntry(project, { env: ctx.env, home: ctx.home }) : null;
  let was = entry?.key ? current.marks?.[entry.key] ?? null : null;
  let wasSaid = entry?.key ? current.said?.[entry.key] ?? null : null;
  const refuse = (why) => { out(`${s.bold("Environment")}  Not marked: ${why}\n`); return !chosen; };
  const problem = said === null ? null : saidProblem(chosen, said);
  if (problem) { out(`${s.red("✗")} Environment not marked: ${problem}\n`); return false; }
  if (!ctx.interactive && said === null && chosen !== "unknown") {
    if (chosen) { out(`${s.red("✗")} Environment not marked: without a terminal the mark needs the person's own words. Ask them which environment this project's database entry points at, then run ${MARK_WITH_WORDS} in the project's folder.\n`); return false; }
    out(was ? `${s.bold("Environment")}  ${was}, as marked earlier. To change it, ${ENV_LATER}.\n`
      : `${s.bold("Environment")}  Not marked, so results are judged as unknown. To mark it, ${ENV_LATER}.\n`);
    return true;
  }
  if (!project || !name) return refuse(`this project names no database entry, so results are judged as unknown. To mark it, ${ENV_LATER}.`);
  if (ctx.dryRun) {
    if (chosen) out(`  ${s.green("✓")} Environment would be marked ${chosen}\n`);
    return true;
  }
  // No entry yet, and a mark to make (a value given, or the question to ask): the person at the terminal can add the
  // entry printed above (step 5) while setup waits, and mark it in this run. Without a terminal nobody can add it now.
  if (entry.fingerprint === null && ctx.interactive && (chosen || !yes)) {
    await ctx.input(`Add the [${name}] entry (step 5 above) to ${tilde(serviceFile(ctx), ctx.home)} now, then press Enter to mark its environment. To do it later, just press Enter.`);
    entry = projectEntry(project, { env: ctx.env, home: ctx.home });
    was = entry.key ? current.marks?.[entry.key] ?? null : null;
    wasSaid = entry.key ? current.said?.[entry.key] ?? null : null;
  }
  if (entry.fingerprint === "unreadable") return refuse(`the [${name}] entry in ${tilde(serviceFile(ctx), ctx.home)} can’t be read. Fix it, then run setup again.`);
  if (entry.fingerprint === null) return refuse(`there is no [${name}] entry in ${tilde(serviceFile(ctx), ctx.home)} yet. Add it (step 5 above), then run setup again.`);
  let value = chosen;
  if (!value) {
    if (yes) { out(was ? `${s.bold("Environment")}  ${was}, as marked earlier.\n` : `${s.bold("Environment")}  Not marked, so results are judged as unknown. To mark it, run setup again without --yes.\n`); return true; }
    value = await ctx.choose(`Which environment does this project's [${name}] database entry (${tilde(serviceFile(ctx), ctx.home)}) point at? ${ENV_WHY}`, [...ENVIRONMENTS], was ?? "unknown");
    if (!value) { out(`Not marked. To mark it, ${ENV_LATER}.\n`); return true; }
  }
  // the person's words name production in full, as the typed word does
  if (value === "production" && value !== was && said === null) {
    const typed = await ctx.input("A production mark lets a check earn a production readiness score. Type production to confirm:");
    if (typed !== "production") { out(`Not marked production${was ? `; it stays ${was}` : ""}.\n`); return !chosen; }
  }
  if (value === was && (said === null || said === wasSaid)) { out(`${s.bold("Environment")}  ${value}, unchanged.\n`); return true; }
  try {
    writeEnvironment(value, { ...where, key: entry.key, said });
    const words = said === null ? "" : `, in your words: "${said}"`;
    out(`${s.bold("Environment")}  marked ${value} for [${name}] in this project${words}${s.dim(` (saved in ${tilde(join(where.configDir, "environment.json"), ctx.home)})`)}\n`);
    return true;
  } catch (error) { out(`  ${s.red("✗")} ${error.message}\n`); return false; }
}

/* The read-only database role, its checks and the connection entry: printed, never run (setup runs no SQL). The SQL is
   shared.json's, the same as the setup page's and client/CLIENT-SETUP.md's; the entry's [section] is this project's
   own name. Once that entry exists, one line. */
const DB = SHARED.database;
const serviceFile = (ctx) => serviceFilePath({ env: ctx.env, home: ctx.home });
/* The entry name this project reads (or would, once setup binds it); phisc_your_app outside a project with none named. */
function entryName(ctx) {
  const project = projectDir(ctx);
  return bindingFor(project, { env: ctx.env }).service ?? (project ? projectServiceName(project) : "phisc_your_app");
}
// Read as libpq, doctor and the inspector read it. An entry with a bad line is still there. "unreadable" when the
// file is there and can't be read.
function hasEntry(ctx, name) {
  let text;
  try { text = readServiceFile({ env: ctx.env, home: ctx.home }); } catch { return "unreadable"; }
  if (text === null) return false;
  try { return parseServiceEntry(text, name) !== null; } catch (error) { if (error instanceof PgServiceError) return true; throw error; }
}
function databaseGuide(ctx) {
  const { out, style: s } = ctx;
  const sql = (text) => { for (const line of text.split("\n")) out(`    ${line}`); out(""); };
  const name = entryName(ctx);
  const has = hasEntry(ctx, name);
  if (has === "unreadable") {
    out(`${s.bold("Your database")}  ${tilde(serviceFile(ctx), ctx.home)} can’t be read, so setup can’t tell if it has the [${name}] entry. Fix it, then run setup again.\n`);
    return;
  }
  if (has) {
    out(`${s.bold("Your database")}  The [${name}] entry is in ${tilde(serviceFile(ctx), ctx.home)}. Its read and write checks: ${GUIDE}#database\n`);
    return;
  }
  out(`${s.bold("Your database (optional, Postgres)")}  Run this SQL once yourself, not through your assistant, as a user who can create roles.`);
  out(s.dim("  Setup runs no SQL. The inspector reads only your database catalog, as phisc_ro, never the rows of a table."));
  out(s.dim(`  To run a block, save it to a file and run it with psql as that user, so it stops at the first error:`));
  out(s.dim(`    ${DB.runFile}\n`));
  out("  1. The read-only role. Give it a password and have it sign in only with that password: never through a trusted");
  out("     socket (a trust or peer line in pg_hba.conf that lets it in without one).");
  sql(DB.role);
  out("     On Supabase, also let it read the bucket list's settings (names, public flag, size and type limits), never the");
  out("     files in them (storage.objects stays closed). Without these three the storage bucket checks can't read anything:");
  sql(DB.supabaseBuckets);
  out("  2. On PostgreSQL 14 or older, and on any database upgraded from one (pg_upgrade or a dump and restore keeps the");
  out("     old grants), every role can create in the public schema. First grant CREATE on public to the app or migration");
  out("     role that relies on it, then revoke it from PUBLIC, in one transaction. This step needs the owner of the public");
  out("     schema or a superuser:");
  sql(DB.pg14Steps);
  out("  3. Check that the role can't read rows. Both must return no rows, and lo_compat_privileges must be off.");
  out("     The first leaves out Supabase's storage.buckets, granted above, as the inspector's own check does:");
  sql(DB.readCheck);
  sql(DB.largeObjectCheck);
  out("  4. Check that the role has no direct write privileges. It must return no rows: no table write grants, no");
  out("     CREATE on any schema or the database, no CREATEDB, and no default privileges that grant a write:");
  sql(DB.writeCheck);
  out(`  5. The connection entry for this project: add this to ${tilde(serviceFile(ctx), ctx.home)}`);
  sql(DB.service.replace(/^\[phisc\]$/m, `[${name}]`));
  out("     and this line to ~/.pgpass, then run chmod 600 ~/.pgpass:");
  sql(DB.pgpass);
  out("  6. Try a write as the role. It must fail with \"permission denied\" (it rolls back either way):");
  sql(DB.writeProbe.replace(/service=phisc"/, `service=${name}"`));
  out(s.dim(`  Functions that run with their owner's rights, and what the role can still do: ${GUIDE}#database\n`));
}

function nextSteps(ctx) {
  const { out, style: s } = ctx;
  out(`${s.bold("Add credit")}  ${SHARED.credit}`);
  out(s.dim(`  $${P.unitUsd} per work unit, prepaid. A practice on a read that ran (the database catalog and settings, secrets, git history, config and SQL files, the replayed migrations) is charged once per object or table shape, whatever its outcome, and every other practice line once; a read that didn't run is not charged. ${SHARED.billing}\n`));
  out(`${s.bold("Try it")}  Start a new session in your project, check that ${SHARED.name} shows connected with its four tools, check_schema, schema_guidance, get_result and record (in Claude Code, enter /mcp; in another assistant, open its MCP settings or tools list), then send:`);
  out(`  ${TRY}\n`);
  out(s.dim(`Guide: ${GUIDE}    Remove: custosa remove\n`));
}

