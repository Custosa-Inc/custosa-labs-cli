import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { saidProblem } from "../lib/inspector/environment.mjs";

// T29 CN10 low 1 (P3 T29-P3-C1456): the development --said pattern must match in linear time, so it stays safe if
// SAID_MAX ever moves. saidProblem caps the text at SAID_MAX, so the test reads the pattern from the source and runs
// it on its own.
const SOURCE = readFileSync(new URL("../lib/inspector/environment.mjs", import.meta.url), "utf8");
const line = SOURCE.split("\n").find((l) => /^\s*\? \/\^.*development.*\$\/i$/.test(l));
const DEVELOPMENT = new RegExp(line.trim().slice(3, -2), "i");

test("--said development pattern: a long run of spaces after yes is refused in linear time", () => {
  const text = `yes${" ".repeat(50000)}x`;
  const start = process.hrtime.bigint();
  assert.equal(DEVELOPMENT.test(text), false);
  const ms = Number(process.hrtime.bigint() - start) / 1e6;
  assert.ok(ms < 500, `took ${ms.toFixed(0)} ms`);
});

test("--said development: the yes clause takes the same words as before", () => {
  for (const said of ["yes development", "yes, development", "yes , development", "yes   development", "YES,  development"]) {
    assert.equal(saidProblem("development", said), null, JSON.stringify(said));
  }
  for (const said of ["yes,development", "yes ,development", "yes,, development", "yes , , development", "yesdevelopment", ", development"]) {
    assert.ok(saidProblem("development", said), JSON.stringify(said));
  }
});
