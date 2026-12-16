/* what `custosa` makes of its arguments: the options, or the exact refusal. --client and --environment take their
   value after = or as the next argument, whatever it is. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { parse } from "../lib/cli.mjs";

const CASES = [
  [[], {"mode":"setup","yes":false,"dryRun":false,"clients":null,"environment":null,"said":null}],
  [["setup"], {"mode":"setup","yes":false,"dryRun":false,"clients":null,"environment":null,"said":null}],
  [["remove","-y"], {"mode":"remove","yes":true,"dryRun":false,"clients":null,"environment":null,"said":null}],
  [["bogus"], "refused: Unknown command \"bogus\"."],
  [["--client=cursor,codex"], {"mode":"setup","yes":false,"dryRun":false,"clients":["cursor","codex"],"environment":null,"said":null}],
  [["--client","cursor"], {"mode":"setup","yes":false,"dryRun":false,"clients":["cursor"],"environment":null,"said":null}],
  [["--client= cursor , codex ,"], {"mode":"setup","yes":false,"dryRun":false,"clients":["cursor","codex"],"environment":null,"said":null}],
  [["--client="], "refused: Unknown assistant \"\". Choose from: claude-code, codex, cursor, vscode, antigravity, gemini-cli."],
  [["--client"], "refused: Unknown assistant \"\". Choose from: claude-code, codex, cursor, vscode, antigravity, gemini-cli."],
  [["--client=nope"], "refused: Unknown assistant \"nope\". Choose from: claude-code, codex, cursor, vscode, antigravity, gemini-cli."],
  [["--client","cursor,nope"], "refused: Unknown assistant \"nope\". Choose from: claude-code, codex, cursor, vscode, antigravity, gemini-cli."],
  [["--clientx"], "refused: Unknown option \"--clientx\"."],
  [["--client=cursor","--client=codex"], {"mode":"setup","yes":false,"dryRun":false,"clients":["codex"],"environment":null,"said":null}],
  [["--environment=staging"], {"mode":"setup","yes":false,"dryRun":false,"clients":null,"environment":"staging","said":null}],
  [["--environment","production"], {"mode":"setup","yes":false,"dryRun":false,"clients":null,"environment":"production","said":null}],
  [["--environment"], "refused: Unknown environment \"\". Choose from: development, staging, production, unknown."],
  [["--environment="], "refused: Unknown environment \"\". Choose from: development, staging, production, unknown."],
  [["--environment=staging=x"], "refused: Unknown environment \"staging=x\". Choose from: development, staging, production, unknown."],
  [["--environment","--yes"], "refused: Unknown environment \"--yes\". Choose from: development, staging, production, unknown."],
  [["--environmentx"], "refused: Unknown option \"--environmentx\"."],
  [["--dry-run","-h","-v"], {"mode":"setup","yes":false,"dryRun":true,"clients":null,"environment":null,"said":null,"help":true,"version":true}],
  [["setup","remove"], "refused: Unknown option \"remove\"."],
  [["-x"], "refused: Unknown option \"-x\"."],
  // remove marks no environment, so it refuses the option rather than ignore it.
  [["remove","--environment=production"], "refused: --environment goes with setup, not remove."],
  // T29 FR3: --said carries the person's own words for the mark; checked here, before anything changes
  [["--environment=production","--said","it's production"], {"mode":"setup","yes":false,"dryRun":false,"clients":null,"environment":"production","said":"it's production"}],
  [["--environment","staging","--said=our staging server"], {"mode":"setup","yes":false,"dryRun":false,"clients":null,"environment":"staging","said":"our staging server"}],
  [["--said=production"], "refused: --said goes with --environment: the person's words for the environment they name."],
  [["--environment=production","--said=prod"], "refused: --said must be the person's own words, one line of at most 300 characters, naming production and no other environment. Words that deny it, hedge, ask, or join it to another word are refused: ask the person for a plain statement such as \"this is production\"."],
  [["--environment=production","--said"], "refused: --said must be the person's own words, one line of at most 300 characters, naming production and no other environment. Words that deny it, hedge, ask, or join it to another word are refused: ask the person for a plain statement such as \"this is production\"."],
  [["--environment=production","--said=non-production"], "refused: --said must be the person's own words, one line of at most 300 characters, naming production and no other environment. Words that deny it, hedge, ask, or join it to another word are refused: ask the person for a plain statement such as \"this is production\"."],
  [["--environment","staging","--said","staging? no"], "refused: --said must be the person's own words, one line of at most 300 characters, naming staging and no other environment. Words that deny it, hedge, ask, or join it to another word are refused: ask the person for a plain statement such as \"this is staging\"."],
  [["--environment=unknown","--said=unknown"], "refused: --said goes with development, staging or production: unknown needs no words."],
  [["remove","--said=staging"], "refused: --said goes with setup, not remove."],
  [["--client","--yes"], "refused: Unknown assistant \"--yes\". Choose from: claude-code, codex, cursor, vscode, antigravity, gemini-cli."],
];

for (const [argv, expected] of CASES) {
  test(`custosa ${argv.join(" ") || "(no arguments)"}`, () => {
    let got;
    try { got = parse(argv); } catch (error) { got = `refused: ${error.message}`; }
    assert.deepEqual(got, expected);
  });
}

/* T29-P5-C73 low 23 (T29-P1-C918 CN8): `custosa --help` names every command bin/custosa.mjs answers, inspect
   --document included, since the README and the client setup guide document it. */
test("custosa --help names inspect --document", async () => {
  const { spawnSync } = await import("node:child_process");
  const { fileURLToPath } = await import("node:url");
  const bin = fileURLToPath(new URL("../bin/custosa.mjs", import.meta.url));
  const out = spawnSync(process.execPath, [bin, "--help"], { encoding: "utf8", env: { PATH: process.env.PATH ?? "" } });
  assert.equal(out.status, 0, out.stderr);
  for (const command of ["custosa login | logout", "custosa doctor [--offline]", "custosa inspect --document <folder>"]) {
    assert.ok(out.stdout.includes(command), `--help should name ${command}`);
  }
});
