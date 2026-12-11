/* The database tests make a throwaway cluster with initdb and pg_ctl. When those are missing, or the cluster won't
 * start, the tests can't run. That fails npm test, it does not skip (T29 C-11): a green run means they ran. Homebrew's
 * postgresql@16 is keg-only, so its bin folder is not on PATH until you add it.
 *
 * A machine that can't have Postgres sets CUSTOSA_TEST_NO_POSTGRES=1. Then the database tests skip, with the reason,
 * and nothing fails. CI never sets it (ci.yml puts the runner's Postgres on PATH). */
import { test } from "node:test";
import assert from "node:assert/strict";

export const NO_POSTGRES = process.env.CUSTOSA_TEST_NO_POSTGRES === "1";

// Call once per file, after startCluster. A cluster with a skip reason gets one failing test that names it, unless
// CUSTOSA_TEST_NO_POSTGRES=1. The database tests themselves keep { skip: cluster.skip } either way.
export function requirePostgres(cluster) {
  if (!cluster.skip || NO_POSTGRES) return;
  test("Postgres is there for the database tests", () => {
    assert.fail(`${cluster.skip}. The database tests need Postgres's initdb and pg_ctl on PATH (for Homebrew's ` +
      "postgresql@16, add its bin folder). To skip them on purpose, set CUSTOSA_TEST_NO_POSTGRES=1.");
  });
}
