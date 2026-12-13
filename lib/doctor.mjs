/* `custosa doctor`: checks this computer's PHI Schema Check setup and prints one pass, warn or fail line per check.
 * Exits 1 when any check fails, else 0.
 *
 * Everything is local except two connections: one unauthenticated GET of the evaluator's liveness probe
 * (client.mjs HEALTH_PATH, /v1/health; skipped with --offline), and the read-only preflight against the project's database entry
 * (catalog.mjs preflightOnly: BEGIN READ ONLY, the preflight query, ROLLBACK). Nothing is sent to Custosa. The sign-in
 * token, the database password and platform tokens are never printed: only whether they are there, and their form.
 *
 * Checks: Node.js version; the custosa command and its version; each supported assistant's entry; the sign-in and
 * its estimated expiry; the evaluator; the project root setting; the project's database entry; the database preflight;
 * the environment mark; the platform token. */
import { existsSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { MIN_NODE, VERSION, nodeSupported, tilde } from "./version.mjs";

const DAY_MS = 86_400_000;
const EXPIRY_WARN_DAYS = 14;

export async function runDoctor({
  env = process.env, home = homedir(), platform = process.platform, out = (line) => console.log(line), offline = false,
  nodeVersion = process.versions.node, fetch = globalThis.fetch, which = null, run = null, now = () => Date.now(),
  preflight = null, cwd = process.cwd(),
} = {}) {
  const counts = { pass: 0, warn: 0, fail: 0 };
  const line = (level, label, detail) => {
    counts[level]++;
    out(`${level.toUpperCase().padEnd(4)}  ${label}${detail ? `: ${detail}` : ""}`);
  };
  const configDir = (await import("./inspector/secrets.mjs")).defaultConfigDir({ env, home });
  out(`PHI Schema Check, a Custosa Labs project: custosa doctor ${VERSION}`);
  out("");

  // 1. Node.js
  const need = MIN_NODE.join(".");
  if (nodeSupported(nodeVersion)) line("pass", "Node.js", `${nodeVersion} (needs ${need} or later)`);
  else line("fail", "Node.js", `${nodeVersion}; the inspector needs Node.js ${need} or later. Install a current Node.js LTS.`);

  // 2. The custosa command the assistants start (clients.mjs INSPECT), at this version
  const cli = which && run ? { which, run } : await import("./cli.mjs");
  const install = `npm i -g custosa@${VERSION}`;
  const bin = cli.which("custosa");
  if (!bin) line("warn", "custosa command", `not installed, so no assistant can start the inspector. Run ${install}.`);
  else {
    const answer = cli.run("custosa", ["--version"]);
    const v = answer.status === 0 ? String(answer.stdout || "").trim() : "";
    if (v === VERSION) line("pass", "custosa command", `${VERSION} (${tilde(bin, home)})`);
    else line("warn", "custosa command", `${v ? `version ${v}` : "didn't say its version"} (${tilde(bin, home)}), not ${VERSION}. Run ${install}.`);
  }

  // 3. The assistants' entries
  try {
    const { CLIENTS } = await import("./clients.mjs");
    const ctx = { home, platform, env, which: cli.which, run: cli.run, interactive: false, dryRun: true, out: () => {} };
    let found = 0;
    for (const client of CLIENTS) {
      let installed = false;
      try { installed = client.installed(ctx); } catch { installed = false; }
      if (!installed) continue;
      found++;
      let state;
      try { const st = client.status(ctx); state = typeof st === "string" ? st : st.state; } catch (error) {
        line("warn", `${client.label} entry`, `couldn't be read (${String(error.message).slice(0, 200)}). Run custosa setup, or set it up by hand.`);
        continue;
      }
      if (state === "configured") line("pass", `${client.label} entry`, "set up (custosa inspect --stdio)");
      else if (state === "outdated") line("warn", `${client.label} entry`, `set up with a different command. Run custosa setup to update it.`);
      else line("warn", `${client.label} entry`, `not set up. Run custosa setup to add it.`);
    }
    if (!found) line("warn", "Assistants", "none of the supported assistants was found on this computer.");
  } catch (error) {
    line("warn", "Assistants", `couldn't be checked (${String(error.message).slice(0, 200)}).`);
  }

  // 4. The sign-in (never printed)
  const auth = await import("./inspector/auth.mjs");
  const client = await import("./inspector/client.mjs");
  const t = auth.readToken({ configDir });
  const url = client.evaluatorUrl({ env, configDir });
  if (t.refused) line("fail", "Sign-in", `the saved sign-in can't be used (${t.refused}). Run custosa login.`);
  // (custosa logout deletes the sign-in here and asks the evaluator to revoke it where the evaluator offers that.)
  else if (!t.token) line("fail", "Sign-in", "not signed in. Run custosa login in a terminal.");
  else {
    let written = null;
    try { written = statSync(auth.tokenPath({ configDir })).mtimeMs; } catch { written = null; }
    const expires = written === null ? null : written + auth.DEVICE_TOKEN_DAYS * DAY_MS;
    const left = expires === null ? null : Math.floor((expires - now()) / DAY_MS);
    const when = expires === null ? "expiry unknown" : `expires about ${new Date(expires).toISOString().slice(0, 10)} (${auth.DEVICE_TOKEN_DAYS} days after sign-in; the token itself carries no date)`;
    const otherHost = !url.problem && !client.issuedBy(url, t.host);
    if (otherHost) line("fail", "Sign-in", `a token is saved for ${t.host}, but the evaluator now configured is ${url.origin}. Run custosa login again.`);
    else if (left !== null && left < 0) line("fail", "Sign-in", `a token is saved for ${t.host}, ${when}: it has likely expired. Run custosa login.`);
    else if (left !== null && left < EXPIRY_WARN_DAYS) line("warn", "Sign-in", `a token is saved for ${t.host}, ${when}. Run custosa login soon.`);
    else line("pass", "Sign-in", `a token is saved for ${t.host}, ${when}`);
  }

  // 5. The evaluator
  if (url.problem) line("fail", "Evaluator", client.LOCAL[url.problem]);
  else if (offline) line("warn", "Evaluator", `${url.origin} (from ${url.source}); not contacted (--offline)`);
  else {
    const h = await client.health(url.url, { fetch });
    if (h.ok) line("pass", "Evaluator", `${url.origin} (from ${url.source}) answers its health check`);
    else line("fail", "Evaluator", `${url.origin} (from ${url.source}) didn't answer its health check (${h.why}). Check the connection, or the address in CUSTOSA_EVALUATOR_URL or evaluator.json.`);
  }

  // 6. The project root setting
  if (env.CUSTOSA_PROJECT_ROOT) {
    const dir = env.CUSTOSA_PROJECT_ROOT;
    let ok = false;
    try { ok = statSync(dir).isDirectory(); } catch { ok = false; }
    const { projectRootProblem } = await import("./inspector/projectroot.mjs");
    const why = ok && /^([A-Za-z]:)?[\\/]/.test(dir) ? await projectRootProblem(dir, { home }) : { message: "it is not an existing folder given as an absolute path" };
    if (why) line("fail", "Project root", `CUSTOSA_PROJECT_ROOT is set to ${dir}, which can't be used: ${why.message}`);
    else line("pass", "Project root", `CUSTOSA_PROJECT_ROOT is ${dir}; it takes precedence over the assistant's roots`);
  }

  // 7. This project's database entry and 8. the database preflight. The project is the one the inspector would read
  // here: CUSTOSA_PROJECT_ROOT, else the git root above this folder (T29 CL2: each project names its own entry).
  const pg = await import("./inspector/pgservice.mjs");
  const { bindingFor, BINDING_ENV, BINDING_PATH } = await import("./inspector/binding.mjs");
  let gitRoot = null;
  for (let dir = resolve(cwd); !gitRoot; dir = dirname(dir)) {
    if (existsSync(join(dir, ".git"))) gitRoot = dir;
    if (dirname(dir) === dir) break;
  }
  const project = env.CUSTOSA_PROJECT_ROOT || gitRoot || cwd;
  const binding = bindingFor(project, { env });
  const label = binding.service ? `[${binding.service}] entry` : "Project database";
  let conn = null;
  if (binding.problem) line("fail", label, `${binding.problem}.`);
  else if (binding.missing) line("warn", label, `this project (${project}) names none (${BINDING_PATH} {"pg_service": "<entry name>"}, or ${BINDING_ENV}), so no database is read. To name one, run custosa setup in the project's folder.`);
  else {
    try {
      conn = pg.readService(binding.service, { env, home });
      const pass = conn.password === undefined || conn.password === null ? "no password found" : `password from ${conn.password_source}`;
      line("pass", label, `${conn.user}@${conn.host}:${conn.port}/${conn.dbname}, sslmode ${conn.sslmode}, ${pass}`);
      if (typeof conn.password === "string" && conn.password.startsWith("sbp_")) {
        line("warn", `[${binding.service}] password`, "it looks like a Supabase personal access token (sbp_), not the phisc_ro role's password. Use the role's own password, and revoke the token if it was pasted by mistake.");
      }
    } catch (error) {
      if (["service_file_missing", "service_missing"].includes(error?.code)) line("warn", label, "none, so the database catalog checks won't run. To add it, run custosa setup and follow the database steps.");
      else line("fail", label, `${error?.message ?? "can't be read"}.`);
    }
  }
  if (conn) {
    if (conn.password === undefined || conn.password === null) line("warn", "Database preflight", "skipped: no password for phisc_ro in the entry or the password file.");
    else if (conn.password.startsWith("sbp_")) line("warn", "Database preflight", `skipped: the [${binding.service}] password looks like a Supabase personal access token (sbp_), so doctor doesn't send it to the database. Put the phisc_ro role's own password there.`);
    else {
      const run = preflight ?? (await import("./inspector/catalog.mjs")).preflightOnly;
      const r = await run(conn);
      if (r.status === "passed") line("pass", "Database preflight", "phisc_ro connects read-only and passes every check");
      else if (r.status === "failed") line("fail", "Database preflight", `phisc_ro has more access than the inspector accepts (${r.message}). Fix its grants as the setup guide says.`);
      else line("warn", "Database preflight", `couldn't connect (${r.reason}). Start the database, or check the [${binding.service}] entry.`);
    }
  }

  // 9. The environment mark, for this project's entry
  const envmod = await import("./inspector/environment.mjs");
  const mark = envmod.environmentFor({ configDir, env, home, root: project });
  if (mark.note) line("warn", "Environment mark", mark.note);
  else if (mark.environment.value === "unknown") line("warn", "Environment mark", `not marked, so results are judged as unknown. Run custosa setup in a terminal in the project's folder to mark it, or have your assistant run ${envmod.MARK_WITH_WORDS} there with your own words.`);
  else {
    const key = envmod.projectEntry(project, { env, home }).key;
    const said = key ? envmod.readEnvironment({ configDir }).said?.[key] ?? null : null;
    line("pass", "Environment mark", `${mark.environment.value} (marked at setup${said === null ? "" : `, in your words: "${said}"`} for this project's [${mark.service}] entry)`);
  }

  // 10. The platform token (form only, never printed)
  const plat = await import("./inspector/platform.mjs");
  const loaded = plat.loadPlatformConfig({ dir: configDir });
  if (loaded.result) {
    if (loaded.result.reason === "no_token") line("pass", "Platform token", "none (platform checks are off)");
    else line("fail", "Platform token", loaded.result.message ?? `platform.json can't be used (${loaded.result.reason}).`);
  } else {
    const notes = plat.platformTokenNotes(loaded.config);
    const provider = typeof loaded.config?.provider === "string" ? loaded.config.provider : "unknown";
    if (notes.length) for (const n of notes) line("warn", "Platform token", n);
    else line("pass", "Platform token", `${provider}; whether it can write isn't judged (see the README, Platform tokens)`);
  }

  out("");
  out(`${counts.pass} passed, ${counts.warn} warnings, ${counts.fail} failed`);
  return counts.fail ? 1 : 0;
}
