import test from "node:test";
import assert from "node:assert/strict";
import { saidProblem } from "../lib/inspector/environment.mjs";

// T29 FR3 (T29-P3-C1264 med 1): --said counts only as a short plain statement: optional "this is", "it is", "it's",
// "our" or "the", then the value word, then optionally database, db, server, environment or app, then only . or !.
// Wording outside that form is refused, whatever words it uses.
const PLAIN = (value) => `ask the person for a plain statement such as "this is ${value}"`;
test("--said outside the plain statement form is refused", () => {
  const refused = {
    production: ["it used to be production", "formerly production", "I think it is production", "might be production",
      "production dump", "production, kidding", "restored from production", "will be production", "production (unconfirmed)",
      "Production database for the clinic app", "Yes, phisc points at our production database", "yes, production",
      "production?", "production database database", "our our production", "this is production.."],
    staging: ["our staging box", "staging, for now", "this was staging"],
    development: ["development or so", "it is the development laptop"],
  };
  for (const [value, words] of Object.entries(refused)) {
    for (const said of words) {
      const problem = saidProblem(value, said);
      assert.ok(problem, `${value}: ${JSON.stringify(said)} must be refused`);
      assert.ok(problem.includes(PLAIN(value)), JSON.stringify(said));
    }
  }
});

test("--said in the plain statement form passes", () => {
  for (const [value, said] of [["production", "this is production"], ["production", "PRODUCTION"], ["production", "it's production"],
    ["production", "our production database"], ["staging", "it is our staging environment"], ["staging", "Staging."],
    ["development", "it is our development database"], ["production", "  this  is   the production db!  "],
    ["production", "It’s production"], ["staging", "the staging server"], ["development", "development app"]]) {
    assert.equal(saidProblem(value, said), null, `${value}: ${JSON.stringify(said)} must pass`);
  }
});
