/* The versions npm lockfiles and manifests give the packages core's auth-bypass table lists (fact schema
 * files.dependency_versions, T29 NC2, work-map I-7; lab/T29/nc2-design.md).
 *
 * dependencyVersionsOf(root, walk, sent, gap, {until, readMax, totalMax}) -> [entry] | null
 *   One entry per npm lockfile or package.json the walk lists (its files and its skipped file entries), sorted by sent
 *   path: {path, ecosystem: "npm", source: lockfile | manifest, status: ok | not_read, reason, packages}. Every match
 *   is listed, docs, examples, tests and vendored folders included: which count is the evaluator's call. Only the
 *   package names in the schema's enum (LISTED, read from contracts/fact_document.schema.json) are ever sent; an ok
 *   file names only the listed packages it has, so packages [] says "none of them". Core holds the CVE table and the
 *   range checks; this sends versions only.
 *
 *   A package item is {name, versions, declared, non_registry}:
 *   - lockfile: versions are the exact registry versions it resolves, nested node_modules copies included, each once.
 *     A copy resolved from git, a file, a link, a workspace or a URL is a separate item {versions: [], non_registry:
 *     true}, so a registry copy beside it still shows its versions.
 *   - manifest (package.json, dependencies, devDependencies, peerDependencies, optionalDependencies): versions [];
 *     declared is the spec text only when no lockfile resolves the package for that folder (the schema: "A manifest's
 *     range when no lockfile resolves it, else null"). A lockfile resolves it when it was read ok, names the package,
 *     and covers the folder: its own folder, or a workspace it records (package-lock packages keys, pnpm importers,
 *     yarn berry workspace: resolutions, bun.lock workspaces; yarn v1 records none, so the root package.json's
 *     workspaces globs stand in). A spec with "/", ":" or "#" (git, github shorthand, file, link, workspace, URL,
 *     npm: alias, catalog:) is non_registry true with declared null: its text is never sent.
 *
 *   Read failures name the file not_read: too_large (over readMax, 32 MB, or past totalMax read across this root),
 *   unreadable, parse_error, and unsupported_format for bun.lockb (binary). Never a silent cut, since absent and
 *   not_read read unknown while a cut could hide a fail:
 *   - a listed package with more than VERSIONS_MAX versions, a version outside the schema's pattern, or a declared
 *     spec the schema or the value screen would refuse (each needed one) makes the entry not_read: too_large for the
 *     count, parse_error for the text.
 *   - more than ENTRIES_MAX files, or the time budget (until) ending before every file is read: the field is absent.
 *   null (sent absent) too when the walk could hide a file (manifests.walkHidesManifests, as files.manifests). */
import { FACT_SCHEMA } from "./schema.mjs";
import { readWalked } from "./walkread.mjs";
import { screenValue } from "./valueshape.mjs";
import { walkHidesManifests } from "./manifests.mjs";

const FIELD = FACT_SCHEMA.properties.files.properties.dependency_versions;
const PKG = FIELD.items.properties.packages;
/** The package names the evaluator's table lists, in the schema's order. */
export const LISTED = Object.freeze([...PKG.items.properties.name.enum]);
export const ENTRIES_MAX = FIELD.maxItems;
export const PACKAGES_MAX = PKG.maxItems;
export const VERSIONS_MAX = PKG.items.properties.versions.maxItems;
const VERSION_RE = new RegExp(PKG.items.properties.versions.items.pattern);
const VERSION_LEN = PKG.items.properties.versions.items.maxLength;
const DECLARED_RE = new RegExp(PKG.items.properties.declared.pattern);
const DECLARED_LEN = PKG.items.properties.declared.maxLength;
export const LOCKFILE_READ_MAX = 32 * 1024 * 1024;
export const TOTAL_READ_MAX = 256 * 1024 * 1024;

const LOCKFILES = new Set(["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"]);
const base = (p) => p.slice(p.lastIndexOf("/") + 1);
const dirOf = (p) => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "");
/** "lockfile", "manifest" or null for a walk path. */
export function sourceOf(path) {
  const b = base(path);
  return LOCKFILES.has(b) ? "lockfile" : b === "package.json" ? "manifest" : null;
}

class ParseError extends Error {}
const fail = (why) => { throw new ParseError(why); };
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isSemver = (v) => typeof v === "string" && v.length <= VERSION_LEN && VERSION_RE.test(v);
// A registry tarball: .../<name>/-/<file>.tgz (npm, yarn and pnpm all write this shape for a registry, private ones too).
const REGISTRY_TARBALL = /^https?:\/\/\S+\/-\/[^/?#]+\.tgz(?:[?#]\S*)?$/;
// A spec or version text that is not a registry range: git, github shorthand, file, link, workspace, URL, npm: alias.
const NON_REGISTRY_TEXT = /[/:#]/;
const stripBom = (t) => (t.charCodeAt(0) === 0xfeff ? t.slice(1) : t);

// name@rest, the scope's @ kept in the name. null when there is no rest.
function splitAt(text) {
  const at = text.indexOf("@", 1);
  return at <= 0 ? null : [text.slice(0, at), text.slice(at + 1)];
}

/* A resolved copy: {name, version} for a registry copy, {name, nonRegistry: true} otherwise. A version is the text a
 * lockfile gives (an npm: alias is followed to its package). An unlisted package's odd entry is never an error: only
 * a listed package's version is checked (lockfilePackages). */
function copyOf(name, version, resolved) {
  if (typeof version === "string" && version.startsWith("npm:")) {
    const s = splitAt(version.slice(4));
    if (s) [name, version] = s;
  }
  if (typeof resolved === "string" && resolved && !REGISTRY_TARBALL.test(resolved)) return { name, nonRegistry: true };
  if (typeof version !== "string") return { name, version: null }; // a listed package with no version: parse_error
  if (isSemver(version)) return { name, version };
  if (NON_REGISTRY_TEXT.test(version)) return { name, nonRegistry: true };
  return { name, version }; // checked against the schema pattern when the entry is built (parse_error if refused)
}

/* ---------------------------------------------------------------- lockfile readers
 * Each -> {copies: [{name, version} | {name, nonRegistry}], workspaces: Set of folders relative to the lockfile's
 * ("" its own) | null (none recorded)}. They throw on text they can't read. */

/** package-lock.json and npm-shrinkwrap.json: the v2/v3 packages map, else the v1 dependencies tree. */
export function readPackageLock(text) {
  const doc = JSON.parse(stripBom(text));
  if (!isObj(doc)) fail("top");
  const copies = [], workspaces = new Set([""]);
  if (doc.packages !== undefined) {
    if (!isObj(doc.packages)) fail("packages");
    for (const [key, e] of Object.entries(doc.packages)) {
      if (!isObj(e)) fail("entry");
      if (key === "") continue;
      const at = key.lastIndexOf("node_modules/");
      if (at < 0) { workspaces.add(key); continue; } // a workspace folder (or a file: dependency's): the app's own
      const folder = key.slice(at + "node_modules/".length);
      const name = typeof e.name === "string" ? e.name : folder;
      if (e.link === true) { copies.push({ name, nonRegistry: true }); continue; }
      copies.push(copyOf(name, e.version, e.resolved));
    }
    return { copies, workspaces };
  }
  const walk = (deps) => {
    if (deps === undefined) return;
    if (!isObj(deps)) fail("dependencies");
    for (const [name, e] of Object.entries(deps)) {
      if (!isObj(e)) fail("entry");
      copies.push(copyOf(name, e.version, e.resolved));
      walk(e.dependencies);
    }
  };
  walk(doc.dependencies);
  return { copies, workspaces };
}

/* A block-YAML subset, enough for the lockfiles pnpm and yarn berry write: block maps, block sequences of scalars,
 * plain and quoted scalars, one-line flow maps and sequences. Anchors, aliases, tags and block scalars are refused
 * (parse_error). Much faster than a full YAML parser on a 30 MB lockfile. */
export function parseLockYaml(text) {
  const docs = parseLockYamlDocuments(text);
  if (docs.length !== 1) fail("documents");
  return docs[0];
}

/** Each document of a stream split by "---" lines (pnpm 10 writes its own config lockfile as a first document). */
export function parseLockYamlDocuments(text) {
  const docs = [];
  let root = null, stack, pending = null; // pending: a key whose value is the block below it
  const start = () => { root = {}; stack = [{ indent: 0, node: root }]; docs.push(root); pending = null; };
  const lines = stripBom(text).split("\n");
  for (let n = 0; n < lines.length; n++) {
    let line = lines[n];
    if (line.endsWith("\r")) line = line.slice(0, -1);
    const content = line.trimStart();
    if (!content || content.startsWith("#")) continue;
    if (/^(?:---|\.\.\.)(?:\s.*)?$/.test(line)) {
      if (/^---\s+\S/.test(line) && !/^---\s+#/.test(line)) fail("document start");
      if (line.startsWith("---")) start(); else root = null;
      continue;
    }
    if (!root) start();
    const indent = line.length - content.length;
    if (line.slice(0, indent).includes("\t")) fail("tab");
    if (pending) {
      if (indent > pending.indent) {
        const node = content === "-" || content.startsWith("- ") ? [] : {};
        pending.parent[pending.key] = node;
        stack.push({ indent, node });
      } else pending.parent[pending.key] = null;
      pending = null;
    }
    while (stack.at(-1).indent > indent) stack.pop();
    const top = stack.at(-1);
    if (top.indent !== indent) fail("indent");
    if (Array.isArray(top.node)) {
      if (!(content === "-" || content.startsWith("- "))) fail("sequence");
      const item = content.slice(1).trim();
      if (/^[^'"{[][^]*?:(?: |$)/.test(item)) fail("sequence map");
      top.node.push(item ? scalar(item) : null);
      continue;
    }
    const [key, rest] = keyOf(content);
    if (Object.hasOwn(top.node, key)) fail("duplicate key");
    if (rest === "") { pending = { parent: top.node, key, indent }; top.node[key] = null; } else top.node[key] = scalar(rest);
  }
  return docs.length ? docs : [{}];
}

function keyOf(content) {
  let key, i;
  if (content[0] === "'" || content[0] === '"') {
    [key, i] = quoted(content, 0);
    if (content[i] !== ":") fail("key");
    i++;
  } else {
    const sp = content.indexOf(": ");
    if (sp >= 0) i = sp + 1;
    else if (content.endsWith(":")) i = content.length;
    else fail("key");
    key = content.slice(0, i - 1).trimEnd();
    if (/^[&*!|>?%@`]/.test(key)) fail("key");
  }
  return [key, content.slice(i).trim()];
}

// [text, index after the closing quote]
function quoted(s, at) {
  const q = s[at];
  if (q === "'") {
    let out = "", i = at + 1;
    for (;;) {
      const j = s.indexOf("'", i);
      if (j < 0) fail("quote");
      out += s.slice(i, j);
      if (s[j + 1] === "'") { out += "'"; i = j + 2; } else return [out, j + 1];
    }
  }
  let i = at + 1;
  while (i < s.length && s[i] !== '"') i += s[i] === "\\" ? 2 : 1;
  if (i >= s.length) fail("quote");
  try { return [JSON.parse(s.slice(at, i + 1)), i + 1]; } catch { return fail("quote"); }
}

function scalar(s) {
  if (/^[&*!|>%@`]/.test(s)) fail("scalar");
  if (s[0] === "'" || s[0] === '"') {
    const [v, i] = quoted(s, 0);
    const tail = s.slice(i).trim();
    if (tail && !tail.startsWith("#")) fail("scalar");
    return v;
  }
  if (s[0] === "{" || s[0] === "[") return flow(s);
  const c = s.search(/ #/);
  return (c >= 0 ? s.slice(0, c) : s).trim();
}

// A one-line flow map or sequence of scalars (nested ones too).
function flow(s) {
  let i = 0;
  const ws = () => { while (s[i] === " ") i++; };
  const plain = (stops) => { const st = i; while (i < s.length && !stops.includes(s[i])) i++; return s.slice(st, i).trim(); };
  const value = (stops) => {
    ws();
    if (s[i] === "{" || s[i] === "[") return node();
    if (s[i] === "'" || s[i] === '"') { const [v, j] = quoted(s, i); i = j; return v; }
    return plain(stops);
  };
  const node = () => {
    const open = s[i++], close = open === "{" ? "}" : "]";
    const out = open === "{" ? {} : [];
    ws();
    if (s[i] === close) { i++; return out; }
    for (;;) {
      if (open === "{") {
        ws();
        let k;
        if (s[i] === "'" || s[i] === '"') { const [v, j] = quoted(s, i); k = v; i = j; ws(); if (s[i] !== ":") fail("flow"); i++; }
        else { const st = i; while (i < s.length && !(s[i] === ":" && (s[i + 1] === " " || s[i + 1] === "," || s[i + 1] === "}")) && s[i] !== "," && s[i] !== "}") i++; k = s.slice(st, i).trim(); if (s[i] === ":") i++; }
        out[k] = s[i - 1] === ":" ? value([",", "}"]) : null;
      } else out.push(value([",", "]"]));
      ws();
      if (s[i] === ",") { i++; continue; }
      if (s[i] === close) { i++; return out; }
      fail("flow");
    }
  };
  const v = node();
  ws();
  if (i < s.length && s[i] !== "#") fail("flow");
  return v;
}

const DEP_SECTIONS = ["dependencies", "devDependencies", "optionalDependencies"];

/** pnpm-lock.yaml, lockfile versions 5 to 9: the packages map (keys /name/1.0.0_peer, /name@1.0.0(peer),
 * name@1.0.0), and link: or file: versions in importers (or a v5/v6 single project's top-level dependencies). */
export function readPnpmLock(text) {
  const copies = [], workspaces = new Set([""]);
  let versioned = false;
  for (const doc of parseLockYamlDocuments(text)) {
    if (!Object.keys(doc).length) continue;
    const lv = String(doc.lockfileVersion ?? "");
    if (!/^[0-9]/.test(lv)) fail("lockfileVersion");
    versioned = true;
    readPnpmDocument(doc, Number.parseFloat(lv) < 6, copies, workspaces);
  }
  if (!versioned) fail("lockfileVersion");
  return { copies, workspaces };
}

function readPnpmDocument(doc, v5, copies, workspaces) {
  if (doc.packages != null && !isObj(doc.packages)) fail("packages");
  for (const [rawKey, e] of Object.entries(doc.packages ?? {})) {
    const entry = isObj(e) ? e : {};
    const res = isObj(entry.resolution) ? entry.resolution : null;
    const offRegistry = res && (res.type !== undefined || res.directory !== undefined || res.repo !== undefined
      || (typeof res.tarball === "string" && !REGISTRY_TARBALL.test(res.tarball)));
    let name, version;
    if (typeof entry.name === "string") { name = entry.name; version = entry.version; }
    else {
      let key = rawKey.startsWith("/") ? rawKey.slice(1) : rawKey.replace(/^[^/@]*\.[^/@]*\//, ""); // a v5 registry host prefix
      const paren = key.indexOf("(");
      if (paren > 0) key = key.slice(0, paren);
      if (v5) {
        const slash = key.lastIndexOf("/");
        if (slash <= 0) continue; // a file: or link: key with no name: no package to name
        name = key.slice(0, slash);
        version = key.slice(slash + 1).split("_")[0];
      } else {
        const s = splitAt(key);
        if (!s) continue;
        [name, version] = s;
      }
    }
    if (offRegistry) copies.push({ name, nonRegistry: true });
    else copies.push(copyOf(name, version, null));
  }
  const local = (deps) => {
    if (!isObj(deps)) return;
    for (const [name, v] of Object.entries(deps)) {
      const ver = isObj(v) ? v.version : v;
      if (typeof ver === "string" && /^(?:link|file|workspace):/.test(ver)) copies.push({ name, nonRegistry: true });
    }
  };
  if (isObj(doc.importers)) {
    for (const [k, imp] of Object.entries(doc.importers)) {
      workspaces.add(k === "." ? "" : k.replace(/^\.\//, ""));
      if (isObj(imp)) for (const s of DEP_SECTIONS) local(imp[s]);
    }
  } else for (const s of DEP_SECTIONS) local(doc[s]);
}

/** yarn.lock: berry (YAML with __metadata; each entry's resolution) or v1 (its own format). */
export function readYarnLock(text) {
  text = stripBom(text);
  return /^__metadata:/m.test(text) ? readYarnBerry(text) : readYarnV1(text);
}

function readYarnBerry(text) {
  const doc = parseLockYaml(text);
  const copies = [], workspaces = new Set([""]);
  for (const [key, e] of Object.entries(doc)) {
    if (key === "__metadata") continue;
    if (!isObj(e) || typeof e.resolution !== "string") fail("entry");
    const s = splitAt(e.resolution);
    if (!s) fail("resolution");
    const [name, ref] = s;
    if (ref.startsWith("workspace:")) {
      const dir = ref.slice("workspace:".length);
      workspaces.add(dir === "." ? "" : dir.replace(/^\.\//, ""));
      copies.push({ name, nonRegistry: true });
    } else if (ref.startsWith("npm:")) copies.push(copyOf(name, typeof e.version === "string" ? e.version : ref.slice(4), null));
    else copies.push({ name, nonRegistry: true }); // git, https, file, link, portal, patch, exec
  }
  return { copies, workspaces };
}

function readYarnV1(text) {
  const copies = [];
  let cur = null;
  const flush = () => {
    if (!cur) return;
    if (cur.version === undefined) fail("version");
    for (const spec of cur.specs) {
      const s = splitAt(spec);
      if (!s) fail("specifier");
      let [name, range] = s;
      if (range.startsWith("npm:")) { const t = splitAt(range.slice(4)); if (!t) fail("alias"); [name, range] = t; }
      if (NON_REGISTRY_TEXT.test(range) || (cur.resolved && !REGISTRY_TARBALL.test(cur.resolved))) copies.push({ name, nonRegistry: true });
      else copies.push(copyOf(name, cur.version, null));
    }
    cur = null;
  };
  for (let line of text.split("\n")) {
    if (line.endsWith("\r")) line = line.slice(0, -1);
    if (!line.trim() || line.trimStart().startsWith("#")) continue;
    if (!line.startsWith(" ")) {
      flush();
      if (!line.endsWith(":")) fail("header");
      cur = { specs: splitSpecs(line.slice(0, -1)), version: undefined, resolved: undefined };
      continue;
    }
    if (!cur) fail("orphan line");
    const m = /^ {2}(version|resolved) (.*)$/.exec(line);
    if (m) cur[m[1]] = m[2].startsWith('"') ? quoted(m[2], 0)[0] : m[2].trim();
  }
  flush();
  return { copies, workspaces: null };
}

function splitSpecs(header) {
  const out = [];
  let i = 0;
  while (i < header.length) {
    while (header[i] === " " || header[i] === ",") i++;
    if (i >= header.length) break;
    if (header[i] === '"') { const [v, j] = quoted(header, i); out.push(v); i = j; }
    else { const j = header.indexOf(",", i); out.push(header.slice(i, j < 0 ? header.length : j).trim()); i = j < 0 ? header.length : j; }
  }
  if (!out.length) fail("header");
  return out;
}

/** JSONC as bun writes it: // and block comments, trailing commas. */
export function parseJsonc(text) {
  text = stripBom(text);
  let out = "", i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === '"') {
      const st = i++;
      while (i < text.length && text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
      out += text.slice(st, ++i);
    } else if (c === "/" && text[i + 1] === "/") { while (i < text.length && text[i] !== "\n") i++; }
    else if (c === "/" && text[i + 1] === "*") { const j = text.indexOf("*/", i + 2); if (j < 0) fail("comment"); i = j + 2; }
    else if (c === ",") {
      let j = i + 1;
      for (;;) { // skip blanks and comments to see if a closer follows
        while (/\s/.test(text[j] ?? "")) j++;
        if (text[j] === "/" && text[j + 1] === "/") { while (j < text.length && text[j] !== "\n") j++; continue; }
        if (text[j] === "/" && text[j + 1] === "*") { const k = text.indexOf("*/", j + 2); if (k < 0) fail("comment"); j = k + 2; continue; }
        break;
      }
      if (text[j] !== "}" && text[j] !== "]") out += c;
      i++;
    } else { out += c; i++; }
  }
  return JSON.parse(out);
}

/** bun.lock: each packages value's first item is "name@version" or "name@<protocol>:...". */
export function readBunLock(text) {
  const doc = parseJsonc(text);
  if (!isObj(doc)) fail("top");
  if (doc.packages !== undefined && !isObj(doc.packages)) fail("packages");
  const copies = [];
  for (const v of Object.values(doc.packages ?? {})) {
    if (!Array.isArray(v) || typeof v[0] !== "string") fail("entry");
    const s = splitAt(v[0]);
    if (!s) fail("entry");
    copies.push(copyOf(s[0], s[1], null));
  }
  const workspaces = isObj(doc.workspaces) ? new Set(Object.keys(doc.workspaces).map((k) => k.replace(/^\.\//, "").replace(/^\.$/, ""))) : new Set([""]);
  workspaces.add("");
  return { copies, workspaces };
}

const READERS = { "package-lock.json": readPackageLock, "npm-shrinkwrap.json": readPackageLock, "pnpm-lock.yaml": readPnpmLock,
  "yarn.lock": readYarnLock, "bun.lock": readBunLock };

/** A lockfile's listed packages: {packages, names: the listed names it has} or {reason}. */
export function lockfilePackages(copies) {
  const by = new Map(LISTED.map((n) => [n, { versions: new Set(), nonRegistry: false, seen: false }]));
  for (const c of copies) {
    const p = by.get(c.name);
    if (!p) continue;
    p.seen = true;
    if (c.nonRegistry) p.nonRegistry = true; else p.versions.add(c.version);
  }
  const packages = [], names = new Set();
  for (const [name, p] of by) {
    if (!p.seen) continue;
    names.add(name);
    const versions = [...p.versions].sort(byVersion);
    if (versions.length > VERSIONS_MAX) return { reason: "too_large" };
    if (versions.some((v) => !isSemver(v) || screenValue(v, null))) return { reason: "parse_error" };
    if (versions.length) packages.push({ name, versions, declared: null, non_registry: false });
    if (p.nonRegistry) packages.push({ name, versions: [], declared: null, non_registry: true });
  }
  return { packages, names };
}

function byVersion(a, b) {
  const pa = a.split(/[.+-]/), pb = b.split(/[.+-]/);
  for (let i = 0; i < 3; i++) if (Number(pa[i]) !== Number(pb[i])) return Number(pa[i]) - Number(pb[i]);
  return a < b ? -1 : a > b ? 1 : 0;
}

/** package.json -> {specs: Map name -> [spec text], workspaces: [glob] | null}. Throws when it isn't a manifest. */
export function readPackageJson(text) {
  const doc = JSON.parse(stripBom(text));
  if (!isObj(doc)) fail("top");
  const specs = new Map();
  for (const s of [...DEP_SECTIONS, "peerDependencies"]) {
    const deps = doc[s];
    if (deps === undefined || deps === null) continue;
    if (!isObj(deps)) fail(s);
    for (const name of LISTED) {
      if (!Object.hasOwn(deps, name)) continue;
      if (typeof deps[name] !== "string") fail("spec");
      if (!specs.has(name)) specs.set(name, []);
      specs.get(name).push(deps[name]);
    }
    // An npm alias of a listed package under another key ("x-hono": "npm:hono@4.0.0"): its range is that package's
    // spec (C1208 med 3). An unlisted target, or a key that is itself listed (read above), is skipped.
    for (const [key, spec] of Object.entries(deps)) {
      if (LISTED.includes(key) || typeof spec !== "string") continue;
      const m = /^npm:((?:@[^/@]+\/)?[^@]+)@(.+)$/.exec(spec.trim());
      if (!m || !LISTED.includes(m[1])) continue;
      if (!specs.has(m[1])) specs.set(m[1], []);
      specs.get(m[1]).push(m[2]);
    }
  }
  const ws = Array.isArray(doc.workspaces) ? doc.workspaces : Array.isArray(doc.workspaces?.packages) ? doc.workspaces.packages : null;
  return { specs, workspaces: ws ? ws.filter((g) => typeof g === "string") : null };
}

/** A manifest's packages, given which listed names a lockfile resolves for its folder: {packages} or {reason}. */
export function manifestPackages(specs, resolved) {
  const packages = [];
  for (const name of LISTED) {
    const list = specs.get(name);
    if (!list) continue;
    const declared = new Set();
    let nonRegistry = false, lockfile = false;
    for (const spec of list) {
      if (NON_REGISTRY_TEXT.test(spec)) nonRegistry = true;
      else if (resolved.has(name)) lockfile = true;
      else {
        if (spec.length > DECLARED_LEN || !DECLARED_RE.test(spec) || screenValue(spec, "declared")) return { reason: "parse_error" };
        declared.add(spec);
      }
    }
    if (lockfile) packages.push({ name, versions: [], declared: null, non_registry: false });
    for (const d of [...declared].sort()) packages.push({ name, versions: [], declared: d, non_registry: false });
    if (nonRegistry) packages.push({ name, versions: [], declared: null, non_registry: true });
  }
  if (packages.length > PACKAGES_MAX) return { reason: "too_large" };
  return { packages };
}

/* A glob against a list of parts: `any` takes any run of them, else `one` matches a single part. Only the last run is
 * tried longer, so the work is at most the two lengths multiplied: a glob in the repo can't stall the check. */
function runMatches(glob, parts, any, one) {
  let g = 0, p = 0, back = -1, from = 0;
  while (p < parts.length) {
    if (g < glob.length && glob[g] === any) { back = g; from = p; g += 1; continue; }
    if (g < glob.length && one(glob[g], parts[p])) { g += 1; p += 1; continue; }
    if (back < 0) return false;
    from += 1; p = from; g = back + 1;
  }
  while (glob[g] === any) g += 1;
  return g === glob.length;
}
// A workspaces glob (yarn v1 / npm): "*" one segment (or part of one), "**" any number of segments.
export function globMatches(glob, dir) {
  const g = glob.replace(/^\.\//, "").replace(/\/+$/, "").split("/").filter(Boolean);
  const segment = (a, b) => runMatches(a, b, "*", (x, y) => x === y);
  return runMatches(g, dir === "" ? [] : dir.split("/"), "**", segment);
}

function covers(lock, dir) {
  if (lock.dir !== "" && dir !== lock.dir && !dir.startsWith(`${lock.dir}/`)) return false;
  const rel = lock.dir === "" ? dir : dir.slice(lock.dir.length + 1);
  if (rel === "") return true;
  if (lock.workspaces) return lock.workspaces.has(rel);
  const globs = lock.globs ?? [];
  return globs.some((g) => !g.startsWith("!") && globMatches(g, rel)) && !globs.some((g) => g.startsWith("!") && globMatches(g.slice(1), rel));
}

export async function dependencyVersionsOf(root, walk, sent, gap, { until = null, readMax = LOCKFILE_READ_MAX, totalMax = TOTAL_READ_MAX } = {}) {
  if (walkHidesManifests(walk, gap)) return null;
  const found = new Map(); // local path -> disk name
  for (const f of walk.files ?? []) if (sourceOf(f.path)) found.set(f.path, f.disk ?? f.path);
  for (const e of walk.notAnalyzed ?? []) if (e.kind === "file" && sourceOf(e.path) && !found.has(e.path)) found.set(e.path, e.path);
  if (found.size > ENTRIES_MAX) return null;
  let total = 0;
  const reads = new Map(); // local path -> {text} | {reason}
  for (const [path, disk] of found) {
    if (until !== null && Date.now() >= until) return null;
    if (base(path) === "bun.lockb") { reads.set(path, { reason: "unsupported_format" }); continue; }
    if (total >= totalMax) { reads.set(path, { reason: "too_large" }); continue; }
    const read = await readWalked(root, disk, Math.min(readMax, totalMax - total));
    if (!read.buf) { reads.set(path, { reason: read.refused === "too_large" ? "too_large" : "unreadable" }); continue; }
    total += read.buf.length;
    reads.set(path, { text: read.buf.toString("utf8") });
  }
  // Manifests first, for yarn v1's workspaces globs.
  const manifests = new Map();
  for (const [path, r] of reads) {
    if (sourceOf(path) !== "manifest" || !r.text) continue;
    try { manifests.set(path, readPackageJson(r.text)); } catch { manifests.set(path, null); }
  }
  const out = new Map(), locks = [];
  for (const [path, r] of reads) {
    if (sourceOf(path) !== "lockfile") continue;
    if (until !== null && Date.now() >= until) return null;
    let got = r.reason ? r : null;
    if (!got) {
      try {
        const { copies, workspaces } = READERS[base(path)](r.text);
        got = lockfilePackages(copies);
        if (got.packages) {
          const dir = dirOf(path);
          const rootManifest = manifests.get(dir ? `${dir}/package.json` : "package.json");
          locks.push({ dir, workspaces, globs: rootManifest?.workspaces ?? null, names: got.names });
        }
      } catch (err) {
        if (!(err instanceof ParseError || err instanceof SyntaxError)) throw err;
        got = { reason: "parse_error" };
      }
    }
    out.set(path, { source: "lockfile", ...got });
  }
  for (const [path, r] of reads) {
    if (sourceOf(path) !== "manifest") continue;
    let got = r.reason ? r : null;
    if (!got) {
      const m = manifests.get(path);
      if (!m) got = { reason: "parse_error" };
      else {
        const dir = dirOf(path);
        const resolved = new Set(locks.filter((l) => covers(l, dir)).flatMap((l) => [...l.names]));
        got = manifestPackages(m.specs, resolved);
      }
    }
    out.set(path, { source: "manifest", ...got });
  }
  const entries = [...out].map(([path, e]) => ({ path: sent(path), ecosystem: "npm", source: e.source,
    status: e.packages ? "ok" : "not_read", reason: e.packages ? null : e.reason, packages: e.packages ?? [] }));
  return entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}
