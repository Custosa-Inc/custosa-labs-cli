/* The project's own import aliases (T29 RS8): compilerOptions.paths and baseUrl of tsconfig.json and jsconfig.json, so
 * an import of "@lib/admin" is read as the local file it names. An import of one of the repo's own packages
 * (workspaces.mjs) is read as its file too.
 *
 * importAliases(files, read, {declared}) -> {resolve, mayBeLocal}, or null when the project has neither.
 *   files: the walked files, [{path}]. read(file) -> its text, or null when it can't be read. declared: the npm packages
 *   the manifests declare (a Set), or null.
 * resolve(spec, from) -> {path, guess}: the walked file the alias names, or null when the alias matches and nothing walked
 *   is there. guess: true when the file is only a package's of that name, which nothing says is reached (workspaces.mjs):
 *   enough for a finding, never for a control. null when the config says nothing about the specifier (a package, or the
 *   @/ and ~/ guess of helpers.mjs).
 * mayBeLocal(spec, from) -> for a specifier with no walked file: true when it names one of the repo's own packages (an
 *   asset, like a stylesheet, aside) or one that may be, when its alias names a place outside the project before any
 *   walked file, or when the importing file's config could not be read whole and it looks like an alias no manifest declares as a package.
 *   Local code may then be there, unseen.
 *
 * As TypeScript reads them: the nearest tsconfig.json above the file (jsconfig.json where a folder has no tsconfig.json);
 * extends followed, the config's own options first; an exact key, then the key with the longest text before its *; its
 * targets in order, from baseUrl, else from the folder of the config that has paths. A config with neither option that
 * lists references (Vite's) takes the first one that has them. A package named in extends isn't read. A target under
 * node_modules is a package's. The first target that exists wins, so a target outside the project (above its root, or an
 * absolute path) ends the list: what is there isn't known. Named limit: a target inside the project that the walk left
 * out (an ignored folder) reads as absent, and the next one is taken.
 *
 * Bounds, on a config no real project has (T29-P5-C348 med 2): EXTENDS_STEPS config reads in all, past which a config is
 * unread, and TARGETS_MAX targets of one alias, past which it names nothing seen. */
import { parseJsonc } from "../files.mjs";
import { dirOf, normalize, walkedAt } from "./helpers.mjs";
import { keyMatcher, ownPackages, TARGETS_MAX } from "./workspaces.mjs";

const CONFIG = /(?:^|\/)(?:ts|js)config\.json$/;
const EXTENDS_MAX = 10; // configs read, at most, in one chain
const CONFIGS_MAX = 2000;
const EXTENDS_STEPS = 20_000;
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const at = (dir, path) => normalize([...dir.split("/"), ...path.split("/")]);
const targetsIn = (value) => [value].flat().filter((t) => typeof t === "string" && !/(?:^|\/)node_modules\//.test(t));
const isAbsolute = (p) => /^(?:[\\/]|[A-Za-z]:)/.test(p);
const isRelative = (p) => /^\.\.?(?:\/|$)/.test(p);
const ASSET = /\.(?:css|scss|sass|less|svg|png|jpe?g|gif|webp|avif|ico|woff2?|json|md|mdx|html|graphql|gql|txt)$/i;
const NONE = { paths: null, baseUrl: null, leafDir: "", unread: false };
const UNREAD = { ...NONE, unread: true };

export async function importAliases(files, read, { declared = null } = {}) {
  const byPath = new Map(files.map((f) => [f.path, f]));
  const paths = new Set(byPath.keys());
  const configs = files.filter((f) => CONFIG.test(f.path));
  const own = await ownPackages(files, read);
  if (!configs.length && !own) return null;

  const docs = new Map(); // path -> its parsed object, or null when it can't be read
  async function docOf(path) {
    if (!docs.has(path)) {
      let doc = null;
      try { doc = parseJsonc((await read(byPath.get(path))).replace(/^\uFEFF/, "")); } catch { /* unread */ }
      docs.set(path, isObj(doc) ? doc : null);
    }
    return docs.get(path);
  }
  const configAt = (dir, ref, names) => {
    const base = at(dir, ref);
    return base === null ? null : names(base).find((p) => paths.has(p)) ?? null;
  };
  let steps = 0;
  const matchers = new Map(); // config path -> the matcher of its own paths
  /* A config's paths ({match, dir}) and baseUrl (a folder from the root), its own before what it extends. */
  async function optionsOf(path, leafDir, chain = []) {
    steps += 1;
    const doc = steps <= EXTENDS_STEPS && chain.length < EXTENDS_MAX && !chain.includes(path) ? await docOf(path) : null;
    if (!doc) return UNREAD;
    const dir = dirOf(path);
    const own = isObj(doc.compilerOptions) ? doc.compilerOptions : {};
    const out = { ...NONE, leafDir };
    if (isObj(own.paths)) {
      if (!matchers.has(path)) matchers.set(path, keyMatcher(own.paths, targetsIn));
      out.paths = { match: matchers.get(path), dir };
    }
    if (typeof own.baseUrl === "string") {
      out.baseUrl = isAbsolute(own.baseUrl) ? null : at(...fromConfigDir(own.baseUrl, dir, leafDir));
      if (out.baseUrl === null) return UNREAD; // above the root: what its aliases name isn't walked
    }
    const parents = (Array.isArray(doc.extends) ? doc.extends : [doc.extends]).filter((e) => typeof e === "string" && isRelative(e));
    for (const parent of parents.reverse()) { // a later one wins over an earlier one
      if (out.paths && out.baseUrl !== null) break;
      const next = configAt(dir, parent, (p) => [p, `${p}.json`]);
      const got = next ? await optionsOf(next, leafDir, [...chain, path]) : UNREAD;
      out.paths ??= got.paths;
      out.baseUrl ??= got.baseUrl;
      out.unread ||= got.unread;
    }
    if (out.paths) out.unread = false; // paths is taken whole, so nothing unread below can add an alias
    return out;
  }
  const byDir = new Map(); // folder -> its config's options
  const inOrder = configs.sort((a, b) => (a.path.endsWith("tsconfig.json") ? 0 : 1) - (b.path.endsWith("tsconfig.json") ? 0 : 1));
  for (const [i, f] of inOrder.entries()) {
    const dir = dirOf(f.path);
    if (byDir.has(dir)) continue;
    if (i >= CONFIGS_MAX) { byDir.set(dir, UNREAD); continue; }
    let options = await optionsOf(f.path, dir);
    const refs = (await docOf(f.path))?.references;
    if (!options.paths && options.baseUrl === null && Array.isArray(refs)) {
      for (const ref of refs.slice(0, EXTENDS_MAX)) {
        const target = typeof ref?.path === "string" ? configAt(dir, ref.path, (p) => [p, `${p}/tsconfig.json`]) : null;
        const got = target ? await optionsOf(target, dirOf(target)) : NONE;
        if (got.paths || got.baseUrl !== null) { options = got; break; }
      }
    }
    byDir.set(dir, options);
  }
  const optionsFor = (from) => {
    for (let dir = dirOf(from); ; dir = dirOf(dir)) {
      if (byDir.has(dir)) return byDir.get(dir);
      if (dir === "") return NONE;
    }
  };

  function aliased(spec, from) {
    const { paths: aliases, baseUrl, leafDir } = optionsFor(from);
    const match = aliases ? aliases.match(spec) : null;
    if (match) {
      const all = match.targets;
      for (const target of all.slice(0, TARGETS_MAX)) {
        const [dir, rest] = fromConfigDir(target, baseUrl ?? aliases.dir, leafDir);
        const stem = isAbsolute(target) ? null : at(dir, rest.replace("*", () => match.star ?? "*"));
        if (stem === null) return { path: null, unseen: true };
        const path = walkedAt(stem, paths);
        if (path) return { path };
      }
      if (all.length > TARGETS_MAX) return { path: null, unseen: true };
      if (all.length && match.star !== spec) return { path: null };
    }
    if (baseUrl !== null) {
      const stem = at(baseUrl, spec);
      const path = stem ? walkedAt(stem, paths) : null;
      if (path) return { path };
    }
    return null;
  }
  const known = new Map(); // a config's options -> specifier -> what aliased says of it there
  function aliasedOnce(spec, from) {
    const options = optionsFor(from);
    if (!known.has(options)) known.set(options, new Map());
    const by = known.get(options);
    if (!by.has(spec)) by.set(spec, aliased(spec, from));
    return by.get(spec);
  }
  const packageName = (spec) => spec.split("/").slice(0, spec.startsWith("@") ? 2 : 1).join("/");
  /* The alias's file, else the own package's. An alias or own package with no walked file is still local. */
  function resolve(spec, from) {
    if (isRelative(spec) || spec.startsWith("/")) return null;
    const alias = aliasedOnce(spec, from);
    if (alias?.path) return alias;
    const mine = own?.resolve(spec, from) ?? null;
    return mine?.path ? mine : alias ? { path: null } : mine;
  }
  const mayBeLocal = (spec, from) => {
    if (isRelative(spec) || ASSET.test(spec)) return false;
    const mine = own?.resolve(spec, from);
    return mine ? mine.path === null : Boolean(aliasedOnce(spec, from)?.unseen) || unreadAlias(spec, from);
  };
  const unreadAlias = (spec, from) => /^[@~#$]/.test(spec) && optionsFor(from).unread && !declared?.has(packageName(spec));
  return { resolve, mayBeLocal };
}

/* "${configDir}/x" is from the folder of the config the compiler was given, not the one the text is in. */
function fromConfigDir(path, dir, leafDir) {
  const m = /^\$\{configDir\}(?:\/|$)(.*)$/s.exec(path);
  return m ? [leafDir, m[1]] : [dir, path];
}
