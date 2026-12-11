# Contributing

Thanks for looking. This is the Custosa Labs CLI, published to npm as `custosa`. Custosa maintains it, and its first
product is PHI Schema Check.

- **Bugs and ideas:** open an issue. For a security problem, follow SECURITY.md instead.
- **Pull requests:** welcome for small fixes. Please open an issue first for anything larger, so we can agree on the
  approach before you spend time on it.
- **Tests:** `npm ci --ignore-scripts`, `node .github/scripts/install-scripts.mjs .`, then `npm test`. Node 20.3 or
  later. The database tests need Postgres's `initdb` and `pg_ctl` on your PATH (Homebrew's `postgresql@16` is
  keg-only, so add its `bin` folder). Without them `npm test` fails and says why; set `CUSTOSA_TEST_NO_POSTGRES=1` to
  skip those tests on purpose. The two 100,000-file tests run with `node scripts/scale-tests.mjs` (CI's scale job).
  The tests that compare the CLI with Custosa's private evaluator skip here; CI prints a warning that names them.
  They read only `CUSTOSA_CORE_CONTRACTS` (the evaluator's `app/contracts` folder) and `CUSTOSA_HOSTED_RULES` (its
  `app/knowledge/rules` folder). A checkout of the evaluator beside this one is not used.
- **What CI runs** (`.github/workflows/ci.yml`), so a branch that passes these locally passes CI:
  - `npm test`, then `npm run test:blackbox` (needs Postgres on PATH too, as above).
  - `npm run check-pack`, `npm run check-ruleset -- --self` and `npm run check-shipped-sql`.
  - `npm audit --omit=dev --audit-level=high`.
  - `node scripts/escape-fake-keys.mjs --check test/fixtures`.
  - [gitleaks](https://github.com/gitleaks/gitleaks) (CI pins the version and its sha256 in ci.yml):
    `gitleaks dir . --no-banner --redact --exit-code 1 --max-decode-depth 0`.
  - [OSV-Scanner](https://github.com/google/osv-scanner): `osv-scanner --lockfile=package-lock.json:./npm-shrinkwrap.json`.
  - The smoke job: `npm pack`, `npm install --ignore-scripts` of the tarball in an empty folder,
    `node .github/scripts/install-scripts.mjs <folder>`, then `CUSTOSA_SMOKE_STRICT=1 node .github/scripts/smoke.mjs
    <folder>`. CI runs it on Linux, macOS and Windows, with Node 20 and 22.
- **The rule set:** the files under `rules/` and `lib/inspector/contracts/` are generated from Custosa's evaluator and
  listed in `rules/manifest.json` with their hashes. Please don't edit them by hand; a change there needs a change on
  the evaluator side first. Open an issue instead.
- **Fake keys in tests:** write them so the file bytes don't spell a key, while the value the test reads stays the
  same. In `.mjs`, put a `\x` escape inside the string (`"sk\x5flive_..."`) or split it (`"sk_" + "live_..."`). In
  JSON and JSONL fixtures, run `node scripts/escape-fake-keys.mjs <file>`, which writes one `\u` escape into each
  key-shaped value. Why: GitHub push protection refuses a push that holds a key-shaped string, even a fake one, and
  it would refuse every fork's push too. CI runs gitleaks on its default rules over the whole tree with no
  allowlist, so it fails the same way.
- **License:** by contributing you agree that your contribution is licensed under the Apache License 2.0 (LICENSE).
