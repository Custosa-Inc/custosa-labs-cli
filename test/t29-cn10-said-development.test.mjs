import test from "node:test";
import assert from "node:assert/strict";
import { saidProblem } from "../lib/inspector/environment.mjs";

// T29 CN10 (P5 cold check T29-P5-C73 finding 13, T29-P1-C918 item 5): clear development statements pass as --said.
// Development alone also takes "my", "local", a leading "yes," and a closing "on my laptop" (machine, computer).
// Unclear, negated or mixed words, and any other environment, stay refused; staging and production keep the C1264 form.
const PLAIN = (value) => `ask the person for a plain statement such as "this is ${value}"`;

const ACCEPTED = [
  ["development", "it is my local development database"],
  ["development", "this is the development database on my laptop"],
  ["development", "yes, development"],
  ["development", "yes development"],
  ["development", "Yes, it is our development database."],
  ["development", "my development db"],
  ["development", "local development"],
  ["development", "the local development server on this machine"],
  ["development", "it's my development environment on my computer!"],
  ["development", "it is our development database"],
];

const REFUSED = [
  ["development", "not development"],
  ["development", "isn't the development db"],
  ["development", "it isn't the development db"],
  ["development", "this is not the development database on my laptop"],
  ["development", "development and production"],
  ["development", "development or production"],
  ["development", "local development and production"],
  ["development", "yes, development and production"],
  ["development", "no, development"],
  ["development", "yes, not development"],
  ["development", "yes, production"],
  ["development", "development?"],
  ["development", "yes, development?"],
  ["development", "maybe my local development database"],
  ["development", "I think it is my local development database"],
  ["development", "it is the development laptop"],
  ["development", "development on my laptop with real data"],
  ["development", "development on the production server"],
  ["development", "the development database on prod"],
  ["development", "this is production"],
  ["development", "staging on my laptop"],
  ["development", "yes yes, development"],
  ["development", "my my development"],
  ["development", "local local development"],
  ["development", "development on my laptop on my laptop"],
  ["production", "yes, production"],
  ["production", "it is my local production database"],
  ["production", "this is the production database on my laptop"],
  ["production", "local production"],
  ["staging", "yes, staging"],
  ["staging", "my local staging db"],
  ["staging", "the staging server on my machine"],
];

test("--said: clear development statements pass (C73 finding 13)", () => {
  for (const [value, said] of ACCEPTED) {
    assert.equal(saidProblem(value, said), null, `${value}: ${JSON.stringify(said)} must pass`);
  }
});

test("--said: unclear, negated, mixed or other-environment words stay refused", () => {
  for (const [value, said] of REFUSED) {
    const problem = saidProblem(value, said);
    assert.ok(problem, `${value}: ${JSON.stringify(said)} must be refused`);
    assert.ok(problem.includes(PLAIN(value)), JSON.stringify(said));
  }
});
