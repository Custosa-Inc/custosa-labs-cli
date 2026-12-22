/* T29 RS8 slice 3: a Python absolute import is read from the folder the app runs in, not only the repo root and src/.
 * In a repo with backend/app/..., "from app.db import admin" named nothing walked, so the file gave no
 * files.elevated_imports row while the list said it was complete. Made-up names only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { elevatedImports, helperModules, summarize } from "../lib/inspector/helpers.mjs";

const ADMIN = "from supabase import create_client\nadmin = create_client(URL, SUPABASE_SERVICE_ROLE_KEY)\n";
const use = (line) => `${line}\n\n\ndef read():\n    return admin.table("notes").select().execute()\n`;
const summaries = (files) => Object.entries(files).map(([path, code]) => summarize(path, "python", code));
function elevated(files) {
  const e = elevatedImports(summaries(files));
  return { rows: e.rows.map((r) => `${r.path} -> ${r.module}`), complete: e.complete };
}
const row = (path, module) => ({ rows: [`${path} -> ${module}`], complete: true });

const FOUND = {
  "backend/ as the app's folder": [{ "backend/app/__init__.py": "", "backend/app/db.py": ADMIN, "backend/app/routes/notes.py": use("from app.db import admin") }, "backend/app/routes/notes.py", "backend/app/db.py"],
  "no __init__.py": [{ "backend/app/db.py": ADMIN, "backend/app/routes/notes.py": use("from app.db import admin") }, "backend/app/routes/notes.py", "backend/app/db.py"],
  "two folders down": [{ "services/api/core/db.py": ADMIN, "services/api/notes.py": use("from core.db import admin") }, "services/api/notes.py", "services/api/core/db.py"],
  "src/ under it": [{ "backend/src/clinic/__init__.py": "", "backend/src/clinic/db.py": ADMIN, "backend/tools/run.py": use("from clinic.db import admin") }, "backend/tools/run.py", "backend/src/clinic/db.py"],
  "a script beside its module": [{ "jobs/db.py": ADMIN, "jobs/sync.py": use("from db import admin") }, "jobs/sync.py", "jobs/db.py"],
  "a package's __init__.py": [{ "backend/app/db/__init__.py": ADMIN, "backend/app/notes.py": use("from app.db import admin") }, "backend/app/notes.py", "backend/app/db/__init__.py"],
};
for (const [what, [files, path, module]] of Object.entries(FOUND)) {
  test(`an elevated client imported from the app's own folder has its row: ${what}`, () => {
    assert.deepEqual(elevated(files), row(path, module));
  });
}

test("the root and src/ still come first", () => {
  const files = { "app/db.py": ADMIN, "backend/app/db.py": "admin = None\n", "backend/app/notes.py": use("from app.db import admin") };
  assert.deepEqual(elevated(files), row("backend/app/notes.py", "app/db.py"));
});

const NONE = {
  "a library, with a module of the same name inside the app's package": { "backend/app/__init__.py": "", "backend/app/supabase.py": ADMIN, "backend/app/notes.py": use("from supabase import admin") },
  "another service's folder": { "billing/core/db.py": ADMIN, "notes/api.py": use("from core.db import admin") },
};
for (const [what, files] of Object.entries(NONE)) {
  test(`no row: ${what}`, () => { assert.deepEqual(elevated(files), { rows: [], complete: true }); });
}

test("a helper module names the importers under the same folder", () => {
  const store = 'def save_note(row):\n    return client.table("notes").insert(row).execute()\n';
  const out = helperModules(summaries({ "backend/app/store.py": store, "backend/app/notes.py": "from app.store import save_note\n\n\ndef post(r):\n    return save_note(r)\n" }));
  assert.deepEqual(out.map((h) => [h.path, h.importers]), [["backend/app/store.py", ["backend/app/notes.py"]]]);
});
