# Custosa Labs CLI

The command-line tool for Custosa Labs projects, published to npm as `custosa`. Its first product is PHI Schema
Check, which checks how a health app handles patient data from inside your AI coding assistant. This CLI adds it to
the AI assistants on your computer.

```bash
npm i -g custosa
custosa setup
```

Assistants start the installed `custosa` command, so a session never waits on a download. This README describes the
version in this repository's package.json. If `npm view custosa version` prints an older version, that is what npm installs today, and some of what follows (tool names, what is charged) is not in it
yet. Read that version's own README on its npm page, https://www.npmjs.com/package/custosa.

It finds Claude Code, Codex, Cursor, VS Code, Antigravity (and Antigravity CLI) and Gemini CLI, shows what it will change, and asks before
changing anything. Then it:

1. registers the local inspector, `custosa inspect --stdio`, as a stdio MCP server named `custosa-phi-schema-check` in
   each assistant it found (an older entry under that name, such as an `npx` one, is replaced). Setup needs the
   `custosa` command on your PATH at its own version; when it is missing or another version, setup changes nothing
   and prints the command to run, `npm i -g custosa@<version>`. If another program named `custosa` comes first on
   your PATH, the assistants would start it instead: setup's version check stops there and names the version that
   program gave (or that it gave none), so rename or remove it, or put npm's global folder ahead of it;
2. names the database entry this project reads: each project has its own entry in `~/.pg_service.conf`, so one
   app's catalog, RLS and fix proofs are never judged against another app's code. The project (the git repository
   you run setup in) names it in `.custosa/config.json` as `{"pg_service": "phisc_<folder name>"}`, which setup writes
   when it names none yet (it asks first, or needs `--yes`; commit the file so teammates use the same name), or the
   assistant's server entry sets `CUSTOSA_PG_SERVICE`; when both are set they must agree. A project that names no entry
   reads no database: there is no shared default entry;
3. prints the SQL for the read-only `phisc_ro` role, the Postgres 14 step, the read and write checks and the connection
   entry. Setup never runs SQL itself: you run it, once, or for a database on your own computer let
   `custosa database` do it (see "A database on this computer" below);
4. asks you to mark the environment this project's entry points at (development, staging, production or unknown).
   With no entry yet, setup waits in the terminal while you add the one it printed, so one run marks it. The mark is
   saved in `~/.config/custosa/environment.json`, mode 0600, keyed by a fingerprint of the entry's host, port and
   database and the project's folder, so a mark made in one project is never read for another. The mark is asked at
   the terminal and production is typed out in full; the evaluator treats it as your own statement. When your
   assistant runs setup for you, with no terminal, it marks the environment only with your own words, a plain
   statement that names it: `--environment production --said "<your words>"`. The words are kept in the mark file,
   on this computer only. A production readiness score needs the entry marked production here; if the entry changes
   later, or there is no entry, the inspector counts the environment as unknown. Fixes are only for a local
   development database: a fix call (`check_schema` goal fix) for an entry with any other mark, unknown included, is
   refused with a message naming the mark, and nothing is sent or charged. On an entry marked development, the
   first fix call of a session asks you once, in your editor, whether to make changes to solve the problems found;
   your yes covers every fix of that session in that project, with no question per fix. Only an entry
   marked development runs fix proofs: on verify, the inspector runs the test SQL the last fix call gave, as
   `phisc_ro` inside a read-only transaction that is rolled back, and sends only pass, fail or unread for each. On any
   other mark it runs none and sends each as unread;
5. signs you in once by running `custosa login` in your terminal: it gives you a code to enter in your browser and
   saves the sign-in token itself, readable only by you. Setup itself writes no token and never prints it. Without a
   terminal it tells you to run `custosa login` yourself.

PHI Schema Check is pay per use: $0.003 per work unit, prepaid, with no per-check cap. A practice on a read that
ran (the database catalog and settings, secrets, git history, config and SQL files, the replayed migrations) is charged
once per object or table shape, whatever its outcome, and every other practice line once; a read that didn't run is not
charged. New accounts start with
$10 of credit at the first sign-in. Top up from $5 or redeem a coupon at https://custosa.com/billing to add to it.
Then start a session in your project and send:

```text
Use PHI Schema Check to review how this app handles patient data. Run the check through to the end on your own and answer the questions you can from the code. Then show me the readiness score, the findings and the decisions only I can make, and ask me before you change any code or database.
```

## The tools

The inspector offers seven MCP tools:

| Tool | Goals | What it sends | Cost |
| ---- | ----- | ------------- | ---- |
| `check_schema` | check (which also sends answers to its questions), fix, verify | a fact document built from the project: table and column names, settings, rule results and file locations; never code, rows or secret values | $0.003 per work unit, charged exactly the work units a call used; a practice on a read that ran is charged once per object or table shape, every other practice line once, and a read that didn't run is not charged |
| `record` | the rows for the checklist a check_schema answer gave: one per place checked, in that answer's session | the fact document again, with the rows: practice ids, file places and database object names; never a note | charged as a check |
| `schema_guidance` | plan, pattern, explain | only the advice request: planned table and column names, a stack and need, or a practice id | the advice rate: the same $0.003 per work unit, where a call costs 1 unit per practice check plus 1 unit per started 1,000 characters of content (a guidance answer runs no practice checks), charged exactly the work units it used |
| `get_result` | a read of a result already returned: one selector its index names, and one part | only the goal, session, selector and part | not charged |
| `query_findings` | the records of the session's last check: every fail and open item, by practice, area, state, severity, place or text | only the goal, session and filters | not charged |
| `read_findings` | records of the last check by id or unanswered, one short line each; or one record's every finding in full (detail) | only the goal, session, ids or detail and offset | not charged |
| `answer_findings` | answers to records of the last check: problem, or ok or not_applicable with an answer code and refs; or one answer for a whole practice, which covers only its records that need no look; an answer that needs a second look waits, and counts only once one agrees; the check is done when every practice is answered | the answers: record and practice ids, outcomes, reason codes, refs and second looks | not charged |

Each refuses a goal or argument that belongs to another and names the right one.

Names and paths that look like a record value or a secret (an email address, a phone number, an SSN or another long
number, a card number, an IP address, a date beside a name, a key or token) are hashed before anything is sent, with
the folders around them and a plain extension kept: `patients/john.doe@example.com.json` is sent as
`patients/u_<16 hex>.json`, the same text on every run. A database name outside Postgres's plain name pattern (a
policy called "Anyone can update") is hashed the same way. The inspector keeps the names it hashed in the run on this
computer only, and the dated report and the answers shown to your assistant name each one beside its hash:
"Anyone can update (u_<16 hex>)". A name that looks like a record value or a secret stays hashed there too.
The inspector screens the whole fact document the way the evaluator does and never sends one it would refuse.
A request of 16 KB or more is sent gzip-compressed (`Content-Encoding: gzip`): the same JSON, in fewer bytes.

The secret scan reads the project's files and its git history: every earlier version of a file that any branch,
tag or other ref still reaches, read from `.git` in plain JavaScript (git itself is never run). A secret committed and
removed later is found there. Only the rule, path, line and a keyed fingerprint are sent. When the history can't be
read in full (a shallow clone, objects borrowed from another repository, a binary key file, the time limit), the scan
says so and the check never reads the repository as free of secrets.
The same walk checks every file name in that history against the data file names (database dumps, CSV, Parquet,
JSON lines, archives). A data file committed and removed later is sent by path, kind and size band only; nothing
in it is sent. A stash is left out of this check, since it is never pushed. The document also says whether every
name in the history was checked.

```bash
custosa setup --client cursor,claude-code   # only these
custosa setup --environment staging         # mark the environment (in a terminal)
custosa setup --environment staging --said "it is our staging database"   # an assistant, with your words
custosa setup --dry-run                      # show what would change, the SQL and the sign-in step; changes nothing
custosa remove                               # take it out again
```

## A database on this computer

`custosa database --dbname <name>`, run in your project's folder, makes the read-only `phisc_ro` role on a local
development database and saves its connection entry. It shows the exact SQL and the lines it will add to your files,
asks once, and does nothing until you type `yes`. Then it signs in as `phisc_ro`, runs the read and write checks, and says
what they found. `--dry-run` prints the SQL and the file changes without connecting to anything.

- **Local only.** The host must be `localhost`, a loopback address or a socket folder, also when it comes from a
  connection string, `PGHOST` or `PGSERVICE`. A forwarded port, a pooler and a database in a container are refused,
  since they can't be told from a remote database. A tunnel can still look local, so check the server it names.
  A database this project marked production or staging is refused too.
- **A person says yes.** It needs a terminal. There is no `--yes`, and an assistant can't answer for you.
- **The password** is random, goes only into your password file (`~/.pgpass`, mode 0600, or `PGPASSFILE`) and is never
  printed. The server gets a SCRAM verifier, so its log doesn't hold the password either.
- **Nothing that exists is changed.** A `phisc_ro` role, an entry or a password line already there stays as it is.
  When the role was made for another database on the same server and its saved password works, only the entry is
  added. Rights every role has (`PUBLIC`) are yours to change: on PostgreSQL 14 and older it prints that step, and
  says the role isn't read-only until you run it.

To undo it, run `DROP ROLE phisc_ro;` and take the entry and the password line out of the two files.

## What it changes

| Assistant   | How                                                                    |
| ----------- | ---------------------------------------------------------------------- |
| Claude Code | `claude mcp add --scope user custosa-phi-schema-check -- custosa inspect --stdio` |
| Codex       | `codex mcp add custosa-phi-schema-check -- custosa inspect --stdio` for a new entry, or `~/.codex/config.toml` when the command isn't installed; an existing entry is always updated in place in `config.toml`. Either way the table gets `startup_timeout_sec = 60` and `tool_timeout_sec = 300`, and a value you set yourself, and the entry's `env`, are kept |
| Cursor      | `~/.cursor/mcp.json`                                                   |
| VS Code     | `code --add-mcp`, or your user `mcp.json`                              |
| Antigravity | `~/.gemini/config/mcp_config.json`, shared with Antigravity CLI (and the older `~/.gemini/antigravity/mcp_config.json` when present) |
| Gemini CLI  | `~/.gemini/settings.json`                                              |

On Windows every entry runs `cmd /c custosa inspect --stdio`, since an assistant can't start the `custosa.cmd` script npm installs directly. Only the `custosa-phi-schema-check` entry is added or removed. Before a settings file is rewritten, the previous version
is saved next to it as `<file>.custosa-backup-<time>`. A file it can't rewrite exactly is left alone and you get the manual steps instead: one with comments or trailing commas,
duplicate keys or a number it can't keep exactly, a read-only file, a link to a missing file, a Codex `config.toml` that isn't valid TOML, or one that
writes `mcp_servers` as an inline table or dotted keys. When an entry is updated, only its command and args are replaced; anything else on it, such as `env`, `disabled`, `cwd` or `envFile`,
is kept. An entry under that name that points at an address (`url`, or a `type` other than `stdio`) is someone else's
server, and is replaced by ours with none of its keys. For Claude Code, setup adds and removes only the user-scope
entry (an old one there is removed and added again, without its env); an entry in the local or project scope is
yours to remove, and setup prints the `claude mcp remove` command for it and changes nothing.

Setup itself sends nothing to Custosa; `custosa login` talks only to the evaluator that issues the sign-in. For other tools, follow https://custosa.com/labs/setup. When setup finds no assistant it
still signs you in, marks the environment and prints the database steps, so you add only the entry by hand. The prompt, price and steps it
prints come from `lib/shared.json`, the same file the setup page uses.

## What the inspector writes

The inspector never changes your database (only `custosa database` does, when you say yes). In your project it writes only in its own `.custosa/` folder:

- `.custosa/state.json`: the decisions a result asks it to keep (a person's decisions, suppressions and grant
  baselines, sealed by Custosa). Commit it, so teammates and CI read the same decisions. It is never written in CI.
- `.custosa/.gitignore`, written only when missing, which leaves its temporary files out of git.

Setup, or `custosa database`, writes `.custosa/config.json` (step 2 above).

Outside the project it keeps two folders, both on this computer only:

- `~/.config/custosa/`: your sign-in, the environment marks and this computer's keys (`CUSTOSA_CONFIG_DIR` moves it).
- `~/.local/state/custosa/<project id>/`: what it keeps for each project. It is under `$XDG_STATE_HOME/custosa/` when
  you set that, and `%LOCALAPPDATA%\custosa\` on Windows. It holds:
  - `reports/`: a dated report and `latest.md`, only when you ask for a report, and a short record of that run;
  - `concerns.json`: the text of the concerns raised in this project;
  - `withheld.jsonl`: notes it held back from sending;
  - `sessions.json` and `proofs.json`: what a later fix or verify needs, so a restart loses nothing.

Earlier versions kept some of these in the project, in `.custosa/local`. The next check moves them out, except a file git
tracks. Nothing is moved in CI.

## What the inspector won't read

The inspector reads the project folder your assistant shares (or the git repository you start it in) and nothing
outside it. It refuses the whole disk, your home folder, a folder above it, and a folder outside any repository that
holds other repositories: open the assistant in the project's own folder instead. One check collects for at most
about 2 minutes; past that, what wasn't read is reported as incomplete, never as passing.

Known limit: a checkout whose `.git` is a file pointing outside the project folder (every `git worktree`, and
submodule checkouts opened on their own) or a `.git` symlink out of it has its git directory outside the folder, which
the inspector never reads. It can't learn which files git tracks, so the files collector is reported as truncated
(`ignore_unverified`) on every run and a coverage-based result can't pass there. Run the check from the main checkout
to get full coverage.

Known limit: the code rules don't read SQL files, such as migrations under `supabase/migrations/`. With no database to
read, the inspector replays the project's migrations into a throwaway Postgres and reads its catalog the same way;
every pass that rests on that replay is held, since it never proves what is deployed, and a fail stands. ORM code
migrations (Rails, Django, Laravel, Knex, TypeORM) aren't replayed.

## Requirements

Node.js 20.3 or later. The inspector checks this when it starts and exits with a message saying so on an older Node.js.

## Timeouts

A whole check can take a few minutes (Claude Code allows more, below): up to about 140 seconds of local work (2 minutes of it collecting), then the evaluator's answer (the inspector waits up to 150 seconds for one request, matching the evaluator host's request timeout). An evaluation, or a retry of one, starts only while at least 90 seconds are left (the evaluator's own 60-second budget and a margin) of both its own 240 seconds and the call's 290; a further project folder is sent under the same rule, and the folders not sent are listed in the answer (`other_roots.not_sent_root_ids`), never dropped. A request already sent is never cut short by these limits, so one that starts near the end may finish after them (at most 150 seconds after it started).

- Codex: setup writes `startup_timeout_sec = 60` (a cold start can pass Codex's 10-second default) and
  `tool_timeout_sec = 300` (its default is 60) on the `custosa-phi-schema-check` table.
- Claude Code: a tool call may stay silent for 30 minutes by default, so a check there gets 590 seconds in all, and up
  to 420 of them for collecting. Most checks need far less. A lower `MCP_TOOL_TIMEOUT` or
  `CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT` (milliseconds) shortens the check to fit; a longer one adds nothing. A value that
  isn't a whole number, or is under 90000, counts as 300000. The inspector can't see a `timeout` set on its own
  server entry: with one under 600000, give `MCP_TOOL_TIMEOUT` the same value in that entry's `env`.
- Claude Desktop isn't set up by this tool. If you add the inspector to `claude_desktop_config.json` by hand, use the
  same `command` and `args` as above; that file has no timeout setting.

## Choosing the project folder

By default the inspector checks the first project folder your assistant shares (MCP roots), or the git repository it
was started in when the assistant shares none. Further folders are listed and checked only on request
(`include_other_roots`, as many as the call's time budget reaches). To name the folder yourself, set `CUSTOSA_PROJECT_ROOT` to its absolute
path in the server entry's `env` (or add `--root <dir>` after `--stdio`). It takes precedence over the assistant's
roots and is checked by the same rules; a missing or refused folder is an error, never a fallback.

## Settings

Two environment variables change where the CLI looks. Neither is needed for normal use. Set them in the terminal where
you run `custosa` and in the server entry's `env`, since an assistant may not pass your terminal's variables on.

| Variable | What it sets | Default |
| -------- | ------------ | ------- |
| `CUSTOSA_EVALUATOR_URL` | the address of the evaluator that checks and sign-ins go to | `https://evaluator.custosa.com` |
| `CUSTOSA_CONFIG_DIR` | the folder that holds this computer's sign-in, environment marks and other private files. Use an absolute path to a folder only you can write to | `~/.config/custosa` |

The evaluator address must be https. Plain http works only for this computer: `localhost`, `127.0.0.1` or `::1`. An
address the CLI can't accept is an error, and nothing is sent. Without the variable, the CLI reads the address from
`evaluator.json` in the config folder, as `{"url": "https://..."}`, and `custosa login` asks before it uses that one.

A sign-in is saved for the address that issued it and is sent only there. After you change the address, run
`custosa login` again. The new sign-in replaces the saved one, so to use a local evaluator beside the usual one, give
it a config folder of its own:

```bash
export CUSTOSA_EVALUATOR_URL=http://127.0.0.1:8080
export CUSTOSA_CONFIG_DIR="$HOME/.config/custosa-local"
custosa login
```

A new config folder starts with no sign-in and no environment marks.

## Commands

```bash
custosa login      # sign in this computer (device code in your browser)
custosa logout     # delete the sign-in here, and revoke it on the server where the evaluator offers that
custosa database --dbname <name>   # make the read-only role on a database on this computer, after one yes
custosa doctor     # check this computer's setup; add --offline to skip the evaluator
custosa inspect --document <folder>   # print the fact document for a folder, built here; no sign-in, nothing sent
```

`custosa logout` deletes the local copy of the token whatever happens, and first asks the evaluator to revoke it
(`POST /v1/token/revoke`). The route comes with the next evaluator release; an evaluator without it answers 404, and
then logout says the server revoke didn't happen, and the token stays valid until it expires (90 days after sign-in) unless you remove it on your billing
page.

## Upgrading

Run `npm i -g custosa@latest`, then start a new assistant session. The entries start the `custosa` command, so they
need no change. `custosa setup` after an upgrade finds them already set up.

## Cancelling a check

A cancel stops collection at once and stops any further evaluation from starting. A request already sent is never
cut off, since the evaluator may charge it: it finishes in the background and is kept (for six hours). A later call
always collects and builds its facts anew; only when it is about to send exactly the same request again does it reuse
that request's Idempotency-Key, so the evaluator answers it once and charges it once. If the project changed, the
kept request is dropped and the answer carries a note with its session, whose results `get_result` reads
without a charge.

`custosa doctor` prints one PASS, WARN or FAIL line per check and exits 1 when any check fails: Node.js, the custosa
command and its version, each assistant's entry, the sign-in and its estimated expiry (the token itself is never
printed), the evaluator's health check (one unauthenticated GET), the project root setting, the project's database entry, the
database preflight (read-only, as `phisc_ro`), the environment mark, and the platform token's form.

## Platform tokens

`~/.config/custosa/platform.json` may hold a token for your hosting platform's API, used only for reads. The inspector
and doctor warn when it is a Supabase personal access token (`sbp_`), which can act as you on every project you can
reach, including writes. Whether an AWS key, a Google OAuth token or an Azure token can write can't be told without
privileged calls (reading or simulating IAM policy), so it isn't judged: give the inspector a read-only credential.
Tokens are never sent to Custosa and never printed.

## MCP protocol version

The inspector serves both current MCP revisions over stdio, through `@modelcontextprotocol/server` 2.3.1: a client that
opens with `initialize` gets 2025-11-25 (or the 2025 revision it asks for), and a client that sends `server/discover`
or a request carrying the per-request `_meta` envelope gets 2026-07-28. The tools and their answers are the same on
both. On 2026-07-28 the inspector asks for your MCP roots in the check_schema result (`input_required`) rather than
with a request of its own; your assistant answers and repeats the call without you seeing it.

The tool list is the same on every run and computer. Its sha256 ships in the package as
`lib/inspector/tools-list.sha256`, so you can check that the tools didn't change between versions.
