/* The repo's own packages (T29 RS8 slice 2): in a monorepo "@acme/db" is a folder of this repo, not an npm package, and
 * "#db" is a key of the importing package's package.json imports.
 *
 * ownPackages(files, read) -> {resolve}, or null when no walked package.json has a name or imports.
 *   files: the walked files, [{path}]. read(file) -> its text, or null when it can't be read.
 * resolve(spec, from) -> {path}: the walked file the specifier names, or null when it names an own package (or an
 *   imports key with a local target) and none is found. null for anything else: an npm package.
 *
 * A package is found by the name in its package.json; one under a test, fixture, migration or script folder is left out,
 * since its name may be a real npm package's. Its file: the exports target ("." or the subpath, any condition, in the
 * order written), else main, module or source, else src/index or index; a subpath with no exports is read from the
 * folder, then src/. A target in a build folder (dist, build, lib, out) is looked up in src/ too, as the walk skips built files. */
import { parseJsonc } from "../files.mjs";
import { dirOf, normalize, NOT_REQUEST_PATH, walkedAt } from "./helpers.mjs";

const PACKAGES_MAX = 2000;
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const at = (dir, path) => normalize([...dir.split("/"), ...path.split("/")]);
const BUILT = /^((?:\.\/)?)(?:dist|build|lib|out)\/(?:(?:esm|cjs|es|types)\/)?/;

export async function ownPackages(files, read) {
  const paths = new Set(files.map((f) => f.path));
  const byName = new Map(); // name -> [{dir, doc}], the shortest path first
  const importsAt = new Map(); // folder -> its package.json's imports, or null
  const found = files.filter((f) => /(?:^|\/)package\.json$/.test(f.path) && !NOT_REQUEST_PATH.test(f.path))
    .sort((a, b) => a.path.length - b.path.length || (a.path < b.path ? -1 : 1));
  for (const f of found.slice(0, PACKAGES_MAX)) {
    let doc = null;
    try { doc = parseJsonc((await read(f)).replace(/^\uFEFF/, "")); } catch { /* unread: no name to know it by */ }
    const dir = dirOf(f.path);
    importsAt.set(dir, isObj(doc?.imports) ? doc.imports : null);
    if (typeof doc?.name !== "string" || !doc.name) continue;
    if (!byName.has(doc.name)) byName.set(doc.name, []);
    byName.get(doc.name).push({ dir, doc });
  }
  if (!byName.size && ![...importsAt.values()].some(Boolean)) return null;

  /* The walked file one of `targets` (paths in `dir`) names, or null. */
  function firstWalked(dir, targets) {
    for (const target of targets) {
      const tries = BUILT.test(target) ? [target, target.replace(BUILT, "$1src/").replace(/\.d\.([cm]?)ts$/, ".$1ts")] : [target];
      for (const t of tries) {
        const stem = at(dir, t);
        const path = stem === null ? null : walkedAt(stem, paths);
        if (path) return path;
      }
    }
    return null;
  }
  function ownFile({ dir, doc }, sub) {
    const exported = doc.exports === undefined ? [] : targetsOf(exportsMap(doc.exports), sub ? `./${sub}` : ".");
    const plain = sub ? [sub, `src/${sub}`]
      : [...[doc.source, doc.module, doc.main].filter((p) => typeof p === "string"), "src/index", "index"];
    return firstWalked(dir, [...exported, ...plain]);
  }
  function resolve(spec, from) {
    if (spec.startsWith("#")) {
      for (let dir = dirOf(from); ; dir = dirOf(dir)) {
        if (importsAt.has(dir)) { // the nearest package.json alone, as Node reads them
          const targets = targetsOf(importsAt.get(dir) ?? {}, spec).filter((t) => t.startsWith("./"));
          return targets.length ? { path: firstWalked(dir, targets) } : null;
        }
        if (dir === "") return null;
      }
    }
    const parts = spec.split("/");
    const n = spec.startsWith("@") ? 2 : 1;
    const own = byName.get(parts.slice(0, n).join("/"));
    if (!own) return null;
    for (const one of own) {
      const path = ownFile(one, parts.slice(n).join("/"));
      if (path) return { path };
    }
    return { path: null };
  }
  return { resolve };
}

/* exports as a map of subpaths: a string, a list or an object of conditions stands for ".". */
const exportsMap = (e) => (isObj(e) && Object.keys(e).some((k) => k.startsWith(".")) ? e : { ".": e });

/* The targets an exports or imports map gives `key`: the exact key, else the pattern with the longest text before its *. */
function targetsOf(map, key) {
  if (Object.hasOwn(map, key) && !key.includes("*")) return leaves(map[key]);
  let best = null;
  for (const pattern of Object.keys(map)) {
    const star = pattern.indexOf("*");
    if (star < 0) continue;
    const head = pattern.slice(0, star), tail = pattern.slice(star + 1);
    if (key.length < head.length + tail.length || !key.startsWith(head) || !key.endsWith(tail)) continue;
    if (!best || head.length > best.head.length) best = { pattern, head, tail };
  }
  if (!best) return [];
  const star = key.slice(best.head.length, key.length - best.tail.length);
  return leaves(map[best.pattern]).map((t) => t.replaceAll("*", () => star));
}
/* Every path in a target, whatever condition or list it sits in, in the order written. */
function leaves(value, depth = 0) {
  if (typeof value === "string") return [value];
  if (value === null || typeof value !== "object" || depth > 8) return [];
  return Object.values(value).flatMap((v) => leaves(v, depth + 1));
}
