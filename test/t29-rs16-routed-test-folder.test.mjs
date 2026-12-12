/* T29 tracker RS16 (P3 C1111): core's file_roles.role_of now reads a framework routing file in a folder named like a
 * test folder, below its routing root, as runtime (dentalerp app/api/settings/communications/test/route.ts, salus
 * src/app/test/page.tsx). notAppCodePath keeps core's test forms, so it reads them as app code too: they run with the
 * app's files and, past their limit, truncate the collector as app code does. A test folder above the root, a folder
 * starting with _, a test file name and a file that isn't a routing file stay not app code. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { notAppCodePath } from "../lib/inspector/rules.mjs";

test("a routing file below its root in a test-named folder is app code", () => {
  for (const p of ["app/api/settings/communications/test/route.ts", "src/app/test/page.tsx", "src/app/api/test/route.js",
    "app/testing/page.jsx", "app/api/spec/[id]/route.ts",
    "apps/web/src/app/admin/tests/page.tsx", "pages/test/index.tsx", "pages/api/tests/send.js", "pages/test/index.vue",
    "src/routes/test/+page.svelte", "src/routes/api/test/+server.ts", "src/routes/test/+page.server.js",
    "APP/API/TEST/ROUTE.TS"]) assert.ok(!notAppCodePath(p), p);
});

test("a test folder above the root, a _ folder, a test name or a non-routing file stays not app code", () => {
  for (const p of ["e2e/pages/login.ts", "tests/app/page.tsx", "cypress/pages/home.tsx", "playwright/app/api/x/route.ts",
    "app/__tests__/page.tsx", "app/api/__mocks__/route.ts", "src/app/test/page.test.tsx", "pages/test/index.spec.tsx",
    "app/test/helpers.ts", "app/test/layout.tsx", "src/routes/test/helpers.ts", "src/test/java/com/x/pages/LoginPage.java",
    "app/tests/test_views.py", "app/tests/page.py"]) assert.ok(notAppCodePath(p), p);
});

// P2 C1036 low 1: only a URL-segment word (test, tests, testing, spec, specs) counts as routed, as in core.
test("a folder word that is no URL segment keeps the file not app code", () => {
  for (const p of ["src/pages/Patients/mocks/patients.ts", "src/pages/Patients/testdata/patients.ts",
    "src/pages/Patients/test-utils/render.tsx", "src/pages/Patients/test_utils/render.tsx",
    "frontend/src/pages/e2e/LoginPage.ts", "web/app/playwright-report/page.js", "app/cypress/page.tsx",
    "app/api/mocks/route.ts", "src/routes/playwright/+page.svelte"]) assert.ok(notAppCodePath(p), p);
});
