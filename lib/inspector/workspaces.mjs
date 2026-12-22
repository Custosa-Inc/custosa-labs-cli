/* The repo's own packages (T29 RS8 slice 2): in a monorepo "@acme/db" is a folder of this repo, not an npm package, and
 * "#db" is a key of the importing package's package.json imports.
 *
 * ownPackages(files, read) -> {resolve}, or null when no walked package.json has a name or imports.
 *   files: the walked files, [{path}]. read(file) -> its text, or null when it can't be read.
 * resolve(spec, from) -> {path, guess}: the walked file the specifier names, or null when it names an own package (or an
 *   imports key with a local target) and none is found, or a package that may be the repo's own (below). guess: true when
 *   nothing says the package is reached by that name. null for anything else: an npm package.
 *
 * A package is found by the name in its package.json. A copy of an npm package is not what runs, so a name is the repo's
 * own only when a workspaces list holds its folder (package.json, pnpm-workspace.yaml, lerna.json) or a manifest declares
 * it as a local one (workspace:, file:, link:, portal:). Else (P5 T29-C352 low 3, C357):
 *   declared as anything else: an npm package when a workspaces list over its folder was read whole, as that list leaves
 *   it out; with none, a list above the checked folder may hold it, so it may be the repo's own: path null.
 *   declared nowhere: left out in a vendored or example folder; elsewhere its file is a guess, as Node can't reach it.
 * One under a test, fixture, migration or script
 * folder is always left out. Named limit: another tool's list of projects (rush.json) isn't read. Its file: the exports target ("." or the subpath, any condition, in the
 * order written), else main, module or source, else src/index or index; a subpath with no exports is read from the
 * folder, then src/. A target in a build folder (dist, build, lib, out) is looked up in src/ too, as the walk skips built files.
 *
 * keyMatcher(map, targetsOf) -> (text) -> {targets, star}, or null: the entry of a paths, exports or imports map that a
 * specifier matches, the exact key (star null), else the key with the longest text before its * (the first written of
 * equals). targets is targetsOf(the entry's value). The keys are indexed and each value read once, so a map of any size
 * costs a lookup, not a walk, per import. TARGETS_MAX targets of one entry are looked up.
 * npmDeclared(files, read) -> Set: the npm packages the walked package.json files name as dependencies. */
import { parse as parseYaml } from "yaml";
import { parseJsonc } from "../files.mjs";
import { globMatches } from "./depversions.mjs";
import { dirOf, normalize, NOT_REQUEST_PATH, walkedAt } from "./helpers.mjs";

const PACKAGES_MAX = 2000;
const SAME_NAME_MAX = 5; // packages of one name looked in; past it an import of that name is held
export const TARGETS_MAX = 20;
const PACKAGE_JSON = /(?:^|\/)package\.json$/;
const LISTS_MAX = 20; // workspaces lists read, nearest the root first
const GLOBS_MAX = 100; // of one list
const GLOB_LENGTH_MAX = 200;
const WORKSPACE_LIST = /(?:^|\/)(?:pnpm-workspace\.yaml|lerna\.json)$/;
const LOCAL_SPEC = /^(?:workspace|file|link|portal):/;
const COPIED = /(?:^|\/)(?:vendors?|third[-_]party|examples?)(?:\/|$)/i;
const DEPENDENCIES = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"];
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const at = (dir, path) => normalize([...dir.split("/"), ...path.split("/")]);
const BUILT = /^((?:\.\/)?)(?:dist|build|lib|out)\/(?:(?:esm|cjs|es|types)\/)?/;

export async function ownPackages(files, read) {
  const paths = new Set(files.map((f) => f.path));
  const byName = new Map(); // name -> [{dir, doc}], the shortest path first
  const importsAt = new Map(); // folder -> the matcher of its package.json's imports, or null
  const found = files.filter((f) => PACKAGE_JSON.test(f.path) && !NOT_REQUEST_PATH.test(f.path))
    .sort((a, b) => a.path.length - b.path.length || (a.path < b.path ? -1 : 1));
  const packages = [], lists = []; // each package.json's {dir, doc}, and each workspaces list's {dir, globs}
  for (const f of found.slice(0, PACKAGES_MAX)) {
    let doc = null;
    try { doc = parseJsonc((await read(f)).replace(/^\uFEFF/, "")); } catch { /* unread: no name to know it by */ }
    packages.push({ dir: dirOf(f.path), doc });
    lists.push({ dir: dirOf(f.path), globs: doc?.workspaces?.packages ?? doc?.workspaces });
  }
  for (const f of files.filter((one) => WORKSPACE_LIST.test(one.path) && !NOT_REQUEST_PATH.test(one.path)).slice(0, PACKAGES_MAX)) {
    let doc = null;
    try { doc = parseYaml(await read(f), { maxAliasCount: 0 }); } catch { /* unread: it lists nothing */ } // JSON is YAML
    lists.push({ dir: dirOf(f.path), globs: doc?.packages });
  }
  const { isMember, isListed } = membersOf(lists);
  const declaredLocal = new Set(), declaredNpm = new Set();
  for (const { doc } of packages) {
    for (const key of DEPENDENCIES) {
      if (isObj(doc?.[key])) for (const [name, spec] of Object.entries(doc[key])) (LOCAL_SPEC.test(spec) ? declaredLocal : declaredNpm).add(name);
    }
  }
  const standing = (dir, name) => {
    if (isMember(dir) || declaredLocal.has(name)) return "own";
    if (declaredNpm.has(name)) return isListed(dir) ? null : "maybe";
    return COPIED.test(dir) ? null : "guess";
  };
  const unsure = new Map(); // name -> "maybe" or "guess", for a name no package holds as its own
  for (const { dir, doc } of packages) {
    importsAt.set(dir, isObj(doc?.imports) ? keyMatcher(doc.imports, leaves) : null);
    const is = typeof doc?.name === "string" && doc.name ? standing(dir, doc.name) : null;
    if (!is || (is !== "own" && byName.has(doc.name) && !unsure.has(doc.name))) continue; // the repo's own one is taken
    if (!byName.has(doc.name) || (is === "own" && unsure.has(doc.name))) byName.set(doc.name, []);
    if (is === "own") unsure.delete(doc.name); else unsure.set(doc.name, is);
    const same = byName.get(doc.name);
    if (same.length < SAME_NAME_MAX) same.push({ dir, doc, exported: doc.exports === undefined ? null : keyMatcher(exportsMap(doc.exports), leaves) });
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
  function ownFile({ dir, doc, exported }, sub) {
    const targets = exported ? targetsOf(exported, sub ? `./${sub}` : ".") : [];
    const plain = sub ? [sub, `src/${sub}`]
      : [...[doc.source, doc.module, doc.main].filter((p) => typeof p === "string"), "src/index", "index"];
    return firstWalked(dir, [...targets, ...plain]);
  }
  const known = new Map(); // a package specifier -> its file, or null
  function resolve(spec, from) {
    if (spec.startsWith("#")) {
      for (let dir = dirOf(from); ; dir = dirOf(dir)) {
        if (importsAt.has(dir)) { // the nearest package.json alone, as Node reads them
          const targets = targetsOf(importsAt.get(dir) ?? (() => null), spec).filter((t) => t.startsWith("./"));
          return targets.length ? { path: firstWalked(dir, targets) } : null;
        }
        if (dir === "") return null;
      }
    }
    const parts = spec.split("/");
    const n = spec.startsWith("@") ? 2 : 1;
    const name = parts.slice(0, n).join("/");
    const own = byName.get(name);
    if (!own) return null;
    if (unsure.get(name) === "maybe") return { path: null };
    if (!known.has(spec)) {
      let path = null;
      for (const one of own) if ((path = ownFile(one, parts.slice(n).join("/")))) break;
      known.set(spec, path);
    }
    return { path: known.get(spec), guess: unsure.has(name) };
  }
  return { resolve };
}

/* isMember(dir): whether a folder is in one of the workspaces lists, each read from its own folder; a "!" glob takes
 * folders out. isListed(dir): whether a list in a folder above it was read whole, so that being in none says something. */
function membersOf(lists) {
  const read = lists.filter((l) => Array.isArray(l.globs)).sort((a, b) => a.dir.length - b.dir.length).slice(0, LISTS_MAX).map(({ dir, globs }) => {
    const all = globs.slice(0, GLOBS_MAX).filter((g) => typeof g === "string" && g.length <= GLOB_LENGTH_MAX);
    return { under: dir === "" ? "" : `${dir}/`, whole: all.length === globs.length, into: all.filter((g) => !g.startsWith("!")), out: all.filter((g) => g.startsWith("!")).map((g) => g.slice(1)) };
  });
  const isListed = (dir) => dir !== "" && read.some(({ under, whole }) => whole && dir.startsWith(under));
  const isMember = (dir) => read.some(({ under, into, out }) => {
    if (!dir.startsWith(under)) return false;
    const rel = dir.slice(under.length);
    return into.some((g) => globMatches(g, rel)) && !out.some((g) => globMatches(g, rel));
  });
  return { isMember, isListed };
}

/* exports as a map of subpaths: a string, a list or an object of conditions stands for ".". */
const exportsMap = (e) => (isObj(e) && Object.keys(e).some((k) => k.startsWith(".")) ? e : { ".": e });

/* The targets an exports or imports map (its matcher) gives `key`. */
function targetsOf(matcher, key) {
  const match = matcher(key);
  if (!match) return [];
  const targets = match.targets.slice(0, TARGETS_MAX);
  return match.star === null ? targets : targets.map((t) => t.replaceAll("*", () => match.star));
}

export function keyMatcher(map, targetsOfValue) {
  const read = new Map(); // key -> its targets
  const targets = (key) => {
    if (!read.has(key)) read.set(key, targetsOfValue(map[key]));
    return read.get(key);
  };
  const byHead = new Map(); // the text before the * -> the text after it -> {key, order}
  for (const [order, key] of Object.keys(map).entries()) {
    const at = key.indexOf("*");
    if (at < 0) continue;
    const head = key.slice(0, at), tail = key.slice(at + 1);
    if (!byHead.has(head)) byHead.set(head, new Map());
    if (!byHead.get(head).has(tail)) byHead.get(head).set(tail, { key, order });
  }
  const lengths = (texts) => [...new Set([...texts].map((t) => t.length))].sort((a, b) => b - a);
  const heads = lengths(byHead.keys());
  const tails = new Map([...byHead].map(([head, by]) => [head, lengths(by.keys())]));
  return (text) => {
    if (Object.hasOwn(map, text) && !text.includes("*")) return { targets: targets(text), star: null };
    for (const n of heads) {
      if (n > text.length) continue;
      const head = text.slice(0, n), by = byHead.get(head);
      if (!by) continue;
      let best = null;
      for (const m of tails.get(head)) {
        if (n + m > text.length) continue;
        const one = by.get(text.slice(text.length - m));
        if (one && (!best || one.order < best.order)) best = { ...one, star: text.slice(n, text.length - m) };
      }
      if (best) return { targets: targets(best.key), star: best.star };
    }
    return null;
  };
}

export async function npmDeclared(files, read) {
  const names = new Set();
  for (const f of files.filter((one) => PACKAGE_JSON.test(one.path)).slice(0, PACKAGES_MAX)) {
    let doc = null;
    try { doc = parseJsonc((await read(f)).replace(/^\uFEFF/, "")); } catch { /* unread: it names nothing */ }
    for (const key of DEPENDENCIES) if (isObj(doc?.[key])) for (const name of Object.keys(doc[key])) names.add(name);
  }
  return names;
}

/* The paths in a target, whatever condition or list they sit in, in the order written; at least the first TARGETS_MAX. */
function leaves(value, depth = 0) {
  if (typeof value === "string") return [value];
  if (value === null || typeof value !== "object" || depth > 8) return [];
  const out = [];
  for (const v of Object.values(value)) {
    out.push(...leaves(v, depth + 1));
    if (out.length >= TARGETS_MAX) break;
  }
  return out;
}
