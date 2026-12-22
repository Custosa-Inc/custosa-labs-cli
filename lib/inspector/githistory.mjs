/* Git history for the secret scan: every file version reachable from the repository's refs that the current commit
 * doesn't hold, so a secret committed and later removed is still found (T29-P1 redesign phase 3, C641).
 *
 * Like gitread.mjs, nothing here runs git or any other program and nothing interprets git config. Objects are read
 * from the git directory with readInsideEx (no symlink, no hard link, size capped), loose objects and packs (index
 * version 2) alike, with deltas applied here. What can't be read in full is said, never skipped quietly:
 *   status "ok" | "empty" (no commit reachable) | "truncated" (reason) | "not_run" (no git directory) | "failed".
 * A truncated or failed read keeps no-committed-secrets from passing; the blobs read before the cut are still
 * scanned, so a secret found there fails it.
 *
 * Reasons: shallow (a shallow clone: history before its cut isn't here), alternates (objects kept in another
 * repository, not followed), time_limit, size_limit (a pack or the total over its cap; or a text version over the
 * per-blob cap, skipped while the read goes on), item_limit (too many
 * commits or blobs), unreadable (a ref, pack or object that couldn't be read or parsed), binary_key_file (a binary
 * blob whose name says it holds a key, which the text scan can't read).
 *
 * -> {status, reason, blobs: [{path, text, commit}], blobCount, commits, skippedBinary, dataPaths, namesComplete}
 *
 * dataName (T29 NE4): when given, every file name the walk meets (current versions too, before any skip) is tested
 * with dataName(path), and each one it accepts is kept in dataPaths, a Map path -> the largest size seen (null when a
 * version was too large to read). The blob is opened only for its size, never for this list. namesComplete is true
 * only when the walk reached every commit (status ok or empty, or truncated size_limit from a large blob skipped
 * after its name was seen); a shallow clone, alternates, a limit or an unreadable object leave it false.
 *
 * onBlob (T29 RS13): when given, each text blob {path, text, commit} goes to `await onBlob(blob)` as it is read and is
 * not kept, so `blobs` stays empty and memory holds one blob at a time, not the whole history. The total byte cap
 * applies only when blobs are kept (no onBlob). An onBlob that throws fails the read (status failed). */
import { createHash } from "node:crypto";
import { inflateSync } from "node:zlib";
import { lstat, readdir } from "node:fs/promises";
import { join } from "node:path";
import { commonGitdir, readInsideEx } from "./gitread.mjs";

export const HISTORY_LIMITS = Object.freeze({
  commits: 20_000,
  blobs: 200_000,
  blobBytes: 1024 * 1024, // a text version bigger than this is a data file, not config: skipped, the read ends size_limit
  totalBytes: 512 * 1024 * 1024, // inflated bytes of history blobs kept, only when no onBlob takes them as read
  packBytes: 1024 * 1024 * 1024, // all packs together
  objectBytes: 64 * 1024 * 1024, // one inflated object (a tree, a commit, a delta's result), checked before inflating
  cacheBytes: 256 * 1024 * 1024, // delta bases kept for reuse
  refBytes: 64 * 1024 * 1024,
  looseBytes: 64 * 1024 * 1024,
});

// A binary file whose name says it holds key material. The text scan can't read it, so it holds the practice.
const KEY_FILE = /(^|\/)(id_(rsa|dsa|ecdsa|ed25519)|[^/]*\.(p12|pfx|jks|keystore|bks|der|p8|kdbx|gpg|asc))$/i;

// A media file the text scan has nothing to read in: a large one is skipped clean as a small one is. Any other large
// binary (a database file, UTF-16 text, an archive) may hold a secret the scan can't see, so it ends the read size_limit
// (T29-P3-C1150 low 1).
const MEDIA_FILE = /\.(png|jpe?g|gif|webp|ico|bmp|tiff?|avif|heic|svgz|woff2?|ttf|otf|eot|mp3|m4a|aac|flac|wav|ogg|opus|mp4|m4v|mov|webm|avi|mkv|pdf)$/i;

const OBJ_TYPES = { 1: "commit", 2: "tree", 3: "blob", 4: "tag" };
const OFS_DELTA = 6, REF_DELTA = 7;

class HistoryStop extends Error {
  constructor(reason) { super(reason); this.reason = reason; }
}

function parseLooseRefLine(text) {
  const t = text.trim();
  if (t.startsWith("ref: ")) return { symbolic: t.slice(5).trim() };
  if (/^([0-9a-f]{40}|[0-9a-f]{64})$/.test(t)) return { oid: t };
  return null;
}

async function listRefFiles(readRoot, dir, rel, out, limits) {
  let names;
  try {
    const st = await lstat(dir);
    if (st.isSymbolicLink() || !st.isDirectory()) return;
    names = await readdir(dir);
  } catch { return; }
  for (const name of names) {
    if (out.length > 100_000) throw new HistoryStop("item_limit");
    const abs = join(dir, name);
    let st;
    try { st = await lstat(abs); } catch { continue; }
    if (st.isSymbolicLink()) continue;
    if (st.isDirectory()) { await listRefFiles(readRoot, abs, `${rel}/${name}`, out, limits); continue; }
    if (!st.isFile() || name.endsWith(".lock")) continue;
    const r = await readInsideEx(readRoot, abs, 4096);
    if (!r.buf) throw new HistoryStop("unreadable");
    const ref = parseLooseRefLine(r.buf.toString("utf8"));
    if (ref?.oid) out.push(ref.oid);
  }
}

/* Every object id a ref points at: HEAD (also a detached one), loose refs under refs/ (branches, tags, remotes,
 * notes and the stash alike: any of them keeps history alive) and packed-refs, peeled tags included. `stash` holds the
 * ids refs/stash points at (loose or packed): a stash is never pushed, so the data-name walk leaves what only it
 * reaches out (T29-P5-C333 low 1). The secret scan reads it like any ref. */
async function refTips(gitdir, common, readRoot, commonRoot, limits) {
  const tips = [];
  const stash = new Set();
  const head = await readInsideEx(readRoot, join(gitdir, "HEAD"), 4096);
  if (head.buf) {
    const ref = parseLooseRefLine(head.buf.toString("utf8"));
    if (ref?.oid) tips.push(ref.oid);
  }
  await listRefFiles(commonRoot, join(common, "refs"), "refs", tips, limits);
  const loose = await readInsideEx(commonRoot, join(common, "refs", "stash"), 4096);
  const own = loose.buf ? parseLooseRefLine(loose.buf.toString("utf8")) : null;
  if (own?.oid) stash.add(own.oid);
  const packed = await readInsideEx(commonRoot, join(common, "packed-refs"), limits.refBytes);
  if (packed.buf) {
    for (const line of packed.buf.toString("utf8").split("\n")) {
      const m = /^\^?([0-9a-f]{40}|[0-9a-f]{64})(\s|$)/.exec(line);
      if (m) tips.push(m[1]);
      if (m && /^[0-9a-f]+ refs\/stash$/.test(line.trim())) stash.add(m[1]);
    }
  } else if (packed.refused !== "missing") throw new HistoryStop("unreadable");
  const all = [...new Set(tips)];
  // a stash id another ref also points at is that ref's history too
  const others = new Set();
  const counted = new Map();
  for (const t of tips) counted.set(t, (counted.get(t) ?? 0) + 1);
  for (const id of stash) if ((counted.get(id) ?? 0) > 1) others.add(id);
  return { tips: all, stash: new Set([...stash].filter((id) => !others.has(id))) };
}

/* A pack index, version 2: sorted object ids and their offsets in the pack. */
function parseIdx(buf, hashLen) {
  if (buf.length < 8 + 256 * 4 || buf.readUInt32BE(0) !== 0xff744f63 || buf.readUInt32BE(4) !== 2) {
    throw new HistoryStop("unreadable");
  }
  const n = buf.readUInt32BE(8 + 255 * 4);
  const namesAt = 8 + 256 * 4;
  const crcAt = namesAt + n * hashLen;
  const offAt = crcAt + n * 4;
  const bigAt = offAt + n * 4;
  if (buf.length < bigAt) throw new HistoryStop("unreadable");
  const ids = new Map();
  for (let i = 0; i < n; i++) {
    const oid = buf.toString("hex", namesAt + i * hashLen, namesAt + (i + 1) * hashLen);
    let off = buf.readUInt32BE(offAt + i * 4);
    if (off & 0x80000000) {
      const j = off & 0x7fffffff;
      if (buf.length < bigAt + (j + 1) * 8) throw new HistoryStop("unreadable");
      off = Number(buf.readBigUInt64BE(bigAt + j * 8));
    }
    ids.set(oid, off);
  }
  return ids;
}

/* Apply a git delta to its base. */
export function applyDelta(base, delta, maxOut = Infinity) {
  let p = 0;
  const varint = () => {
    let v = 0, shift = 0, b;
    do {
      if (p >= delta.length) throw new HistoryStop("unreadable");
      b = delta[p++]; v += (b & 0x7f) * 2 ** shift; shift += 7;
    } while (b & 0x80);
    return v;
  };
  const baseLen = varint();
  if (baseLen !== base.length) throw new HistoryStop("unreadable");
  const outLen = varint();
  if (outLen > maxOut) throw new HistoryStop("size_limit");
  const out = Buffer.alloc(outLen);
  let o = 0;
  while (p < delta.length) {
    const op = delta[p++];
    if (op & 0x80) {
      let off = 0, size = 0;
      for (let i = 0; i < 4; i++) if (op & (1 << i)) off += delta[p++] * 2 ** (8 * i);
      for (let i = 0; i < 3; i++) if (op & (1 << (4 + i))) size += delta[p++] * 2 ** (8 * i);
      if (size === 0) size = 0x10000;
      if (off + size > base.length || o + size > outLen) throw new HistoryStop("unreadable");
      base.copy(out, o, off, off + size); o += size;
    } else if (op) {
      if (p + op > delta.length || o + op > outLen) throw new HistoryStop("unreadable");
      delta.copy(out, o, p, p + op); o += op; p += op;
    } else throw new HistoryStop("unreadable");
  }
  if (o !== outLen) throw new HistoryStop("unreadable");
  return out;
}

class ObjectStore {
  constructor(objectsDir, readRoot, hashLen, limits) {
    this.dir = objectsDir; this.readRoot = readRoot; this.hashLen = hashLen; this.limits = limits;
    this.packs = []; // {buf, ids: Map oid->offset, ends: Map offset->next offset}
    this.cachedBytes = 0; // delta bases kept, all packs
  }

  /* Inflate at most `max` bytes: a stream that would give more is a size_limit, never a buffer as big as it claims. */
  inflate(buf, max) {
    try { return inflateSync(buf, { maxOutputLength: Math.max(1, max) }); } catch (err) {
      throw new HistoryStop(err?.code === "ERR_BUFFER_TOO_LARGE" || err instanceof RangeError ? "size_limit" : "unreadable");
    }
  }

  async load() {
    const packDir = join(this.dir, "pack");
    let names = [];
    try {
      const st = await lstat(packDir);
      if (!st.isSymbolicLink() && st.isDirectory()) names = await readdir(packDir);
    } catch { names = []; }
    let total = 0;
    for (const name of names.filter((n) => n.endsWith(".idx")).sort()) {
      const idx = await readInsideEx(this.readRoot, join(packDir, name), this.limits.packBytes);
      const pack = await readInsideEx(this.readRoot, join(packDir, name.replace(/\.idx$/, ".pack")), this.limits.packBytes);
      if (!idx.buf || !pack.buf) throw new HistoryStop(idx.refused === "too_large" || pack.refused === "too_large" ? "size_limit" : "unreadable");
      total += idx.buf.length + pack.buf.length;
      if (total > this.limits.packBytes) throw new HistoryStop("size_limit");
      const ids = parseIdx(idx.buf, this.hashLen);
      const sorted = [...new Set(ids.values())].sort((a, b) => a - b);
      const ends = new Map();
      for (let i = 0; i < sorted.length; i++) ends.set(sorted[i], i + 1 < sorted.length ? sorted[i + 1] : pack.buf.length - this.hashLen);
      if (pack.buf.toString("latin1", 0, 4) !== "PACK") throw new HistoryStop("unreadable");
      this.packs.push({ buf: pack.buf, ids, ends, bases: new Map() });
    }
  }

  async read(oid) {
    const hex = oid.toLowerCase();
    for (const pack of this.packs) {
      const off = pack.ids.get(hex);
      if (off !== undefined) return this.readPacked(pack, off, 0);
    }
    const loose = await readInsideEx(this.readRoot, join(this.dir, hex.slice(0, 2), hex.slice(2)), this.limits.looseBytes);
    if (!loose.buf) {
      if (loose.refused === "missing") return null;
      throw new HistoryStop(loose.refused === "too_large" ? "size_limit" : "unreadable");
    }
    const raw = this.inflate(loose.buf, this.limits.objectBytes + 64);
    const nul = raw.indexOf(0);
    const m = /^(commit|tree|blob|tag) (\d+)$/.exec(raw.toString("latin1", 0, nul));
    if (nul < 0 || !m) throw new HistoryStop("unreadable");
    return { type: m[1], data: raw.subarray(nul + 1) };
  }

  readPacked(pack, off, depth) {
    if (depth > 64) throw new HistoryStop("unreadable");
    const cached = pack.bases.get(off);
    if (cached) return cached;
    const buf = pack.buf;
    let p = off;
    let b = buf[p++];
    const type = (b >> 4) & 7;
    let size = b & 15, shift = 4;
    while (b & 0x80) { b = buf[p++]; size += (b & 0x7f) * 2 ** shift; shift += 7; }
    let base = null;
    if (type === OFS_DELTA) {
      b = buf[p++];
      let rel = b & 0x7f;
      while (b & 0x80) { b = buf[p++]; rel = ((rel + 1) * 128) + (b & 0x7f); }
      base = this.readPacked(pack, off - rel, depth + 1);
    } else if (type === REF_DELTA) {
      const baseOid = buf.toString("hex", p, p + this.hashLen); p += this.hashLen;
      const at = pack.ids.get(baseOid);
      if (at === undefined) throw new HistoryStop("unreadable"); // a thin pack's base elsewhere: not followed
      base = this.readPacked(pack, at, depth + 1);
    } else if (!OBJ_TYPES[type]) throw new HistoryStop("unreadable");
    // the entry's header says how big it inflates to: checked before inflating, and the inflate held to it
    if (size > this.limits.objectBytes) throw new HistoryStop("size_limit");
    const data = this.inflate(buf.subarray(p, pack.ends.get(off) ?? buf.length), size);
    if (data.length !== size) throw new HistoryStop("unreadable");
    const obj = base ? { type: base.type, data: applyDelta(base.data, data, this.limits.objectBytes) } : { type: OBJ_TYPES[type], data };
    if (obj.type !== "blob" && this.cachedBytes + obj.data.length <= this.limits.cacheBytes) {
      pack.bases.set(off, obj);
      this.cachedBytes += obj.data.length;
    }
    return obj;
  }
}

function parseCommit(data, hashLen) {
  const text = data.toString("latin1", 0, Math.min(data.length, 64 * 1024));
  const head = text.split("\n\n", 1)[0];
  const tree = /^tree ([0-9a-f]+)$/m.exec(head)?.[1];
  const parents = [...head.matchAll(/^parent ([0-9a-f]+)$/gm)].map((m) => m[1]);
  if (!tree || tree.length !== hashLen * 2) throw new HistoryStop("unreadable");
  return { tree, parents };
}

function* treeEntries(data, hashLen) {
  let p = 0;
  while (p < data.length) {
    const sp = data.indexOf(0x20, p), nul = data.indexOf(0, sp);
    if (sp < 0 || nul < 0 || nul + 1 + hashLen > data.length) throw new HistoryStop("unreadable");
    const mode = data.toString("latin1", p, sp);
    const name = data.toString("utf8", sp + 1, nul);
    const oid = data.toString("hex", nul + 1, nul + 1 + hashLen);
    p = nul + 1 + hashLen;
    yield { mode, name, oid };
  }
}

/* UTF-16 text: a byte-order mark, or zero bytes on one parity only with mostly printable ASCII on the other
 * (NUL-interleaved ASCII, as secrets.mjs reads it). T29 RS13 slice 3: such a blob is text for the scan, which reads
 * UTF-16 as it does in the working tree's files. T29-P3-C1159 low 1: zeros on one parity alone are not enough, since a
 * binary blob with non-ASCII bytes between its zeros would then read truncated unreadable. */
const printable = (b) => b === 0x09 || b === 0x0a || b === 0x0d || (b >= 0x20 && b <= 0x7e);
export function looksUtf16(buf) {
  if (buf.length >= 2 && ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff))) return true;
  const n = Math.min(buf.length, 8000) & ~1;
  if (n < 2) return false;
  let even = 0, odd = 0, evenAscii = 0, oddAscii = 0;
  for (let i = 0; i < n; i += 2) {
    if (buf[i] === 0) even++; else if (printable(buf[i])) evenAscii++;
    if (buf[i + 1] === 0) odd++; else if (printable(buf[i + 1])) oddAscii++;
  }
  const half = n / 2;
  return (odd >= 0.9 * half && even <= 0.02 * half && evenAscii >= 0.9 * (half - even))
    || (even >= 0.9 * half && odd <= 0.02 * half && oddAscii >= 0.9 * (half - odd));
}
const isBinary = (buf) => buf.subarray(0, 8000).includes(0) && !looksUtf16(buf);

/* loc is gitread.locateGitdir's result. prefix: for an enclosing repository, only paths under it are kept, relative
 * to it. deadline: epoch ms or null. */
export async function readHistory(loc, { deadline = null, limits = HISTORY_LIMITS, onBlob: take = null, dataName = null } = {}) {
  const dataPaths = new Map();
  const result = (status, reason, extra = {}) => ({ status, reason, blobs: [], blobCount: 0, commits: 0, skippedBinary: 0,
    dataPaths, namesComplete: false, ...extra });
  if (!loc?.gitdir) return result("not_run", loc?.reason ?? "no_git_dir");
  const readRoot = loc.gitRoot ?? loc.realBoundary ?? loc.realRoot;
  const under = loc.layout === "enclosing" && loc.prefix ? `${loc.prefix}/` : "";
  const blobs = [];
  let commits = 0, skippedBinary = 0, kept = 0, blobCount = 0, skippedLarge = 0;
  const stop = (reason) => result("truncated", reason, { blobs, blobCount, commits, skippedBinary });
  try {
    // T29 A1 CH-C15-1: a linked worktree's objects and refs are in the main repository's .git (commonGitdir), read
    // under that dir's own boundary; a commondir it can't vouch for reads unreadable, never a pass.
    const commonAt = await commonGitdir(loc);
    if (!commonAt) throw new HistoryStop("unreadable");
    const { dir: common, root: commonRoot } = commonAt;
    const objects = join(common, "objects");
    const alt = await readInsideEx(commonRoot, join(objects, "info", "alternates"), 64 * 1024);
    const shallow = await readInsideEx(commonRoot, join(common, "shallow"), 64 * 1024 * 1024);
    const { tips, stash } = await refTips(loc.gitdir, common, readRoot, commonRoot, limits);
    if (!tips.length) return result("empty", null, { namesComplete: true });
    const hashLen = tips[0].length / 2;
    const store = new ObjectStore(objects, commonRoot, hashLen, limits);
    await store.load();

    // The current commit's file versions that the working tree still holds byte for byte were scanned as files;
    // history adds the others. A HEAD version the working copy has changed (an uncommitted edit that took a secret
    // out) is history like any other: it is in every clone.
    const current = new Set();
    const algo = hashLen === 32 ? "sha256" : "sha1";
    const sameOnDisk = async (oid, rel) => {
      const r = await readInsideEx(loc.realRoot, join(loc.realRoot, ...rel.split("/")), limits.objectBytes);
      if (!r.buf) return false;
      const h = createHash(algo).update(`blob ${r.buf.length}\0`).update(r.buf).digest("hex");
      return h === oid;
    };
    // An enclosing repository: only trees on the way to the root's folder or inside it are read.
    const inside = (path) => !under || `${path}/`.startsWith(under);
    const above = (path) => !!under && (path === "" || under.startsWith(`${path}/`));
    const headRef = await readInsideEx(readRoot, join(loc.gitdir, "HEAD"), 4096);
    let headOid = headRef.buf ? parseLooseRefLine(headRef.buf.toString("utf8")) : null;
    if (headOid?.symbolic) {
      const r = await readInsideEx(commonRoot, join(common, headOid.symbolic), 4096);
      headOid = r.buf ? parseLooseRefLine(r.buf.toString("utf8")) : null;
      if (!headOid) { // a packed branch
        const packed = await readInsideEx(commonRoot, join(common, "packed-refs"), limits.refBytes);
        const want = (await readInsideEx(readRoot, join(loc.gitdir, "HEAD"), 4096)).buf.toString("utf8").trim().slice(5);
        const line = packed.buf?.toString("utf8").split("\n").find((l) => l.endsWith(` ${want}`));
        headOid = line ? { oid: line.split(" ")[0] } : null;
      }
    }
    const seenTrees = new Set();
    const walkTree = async (treeOid, path, onBlob) => {
      if (!inside(path) && !above(path)) return;
      // A tree inside the root's folder is read once per pass: its blobs are deduplicated by id, so the path it is
      // met at again adds nothing. One above it is keyed by its path too, since what lies under the folder depends on it.
      const key = `${onBlob === null ? "h" : "w"}${treeOid}${inside(path) ? "" : `:${path}`}`;
      if (seenTrees.has(key)) return;
      seenTrees.add(key);
      if (deadline !== null && Date.now() >= deadline) throw new HistoryStop("time_limit");
      const t = await store.read(treeOid);
      if (!t || t.type !== "tree") throw new HistoryStop("unreadable");
      for (const e of treeEntries(t.data, hashLen)) {
        const p = path ? `${path}/${e.name}` : e.name;
        if (e.mode === "40000") await walkTree(e.oid, p, onBlob);
        else if (e.mode === "160000" || !inside(p)) continue; // a submodule's commit; a file outside the root's folder
        else if (onBlob === null) { if (await sameOnDisk(e.oid, p.slice(under.length))) current.add(e.oid); }
        else await onBlob(e.oid, p);
      }
    };
    if (headOid?.oid) {
      const c = await store.read(headOid.oid);
      if (c?.type === "commit") await walkTree(parseCommit(c.data, hashLen).tree, "", null);
    }

    const blobSeen = new Set();
    // T29 NE4: a data file's name in history, with its size. Checked before the skips below: a version the working
    // tree still holds, or a blob met before at another path, is still a data file at this path in a commit.
    const sizes = new Map();
    const noteData = async (oid, rel) => {
      let size = sizes.get(oid);
      if (size === undefined) {
        try {
          const b = await store.read(oid);
          if (!b || b.type !== "blob") throw new HistoryStop("unreadable");
          size = b.data.length;
        } catch (err) {
          if (!(err instanceof HistoryStop) || err.reason !== "size_limit") throw err;
          size = null; // too large to read: the size is unknown, at least the object cap
        }
        sizes.set(oid, size);
      }
      const had = dataPaths.get(rel);
      if (!dataPaths.has(rel) || (had !== null && (size === null || size > had))) dataPaths.set(rel, size);
    };
    const onBlob = async (oid, path) => {
      if (!inside(path)) return;
      if (namesOn && dataName && dataName(path.slice(under.length))) await noteData(oid, path.slice(under.length));
      if (current.has(oid) || blobSeen.has(oid)) return;
      blobSeen.add(oid);
      const rel = path.slice(under.length);
      if (blobSeen.size > limits.blobs) throw new HistoryStop("item_limit");
      if (deadline !== null && Date.now() >= deadline) throw new HistoryStop("time_limit");
      const b = await store.read(oid);
      if (!b || b.type !== "blob") throw new HistoryStop("unreadable");
      // T29 RS13 slice 2: a large blob no longer ends the read. A binary one holds the scan as a key file; a large
      // media file is skipped as a small binary is; any other large one, text or binary, is skipped and the read goes
      // on and ends size_limit, never clean.
      if (isBinary(b.data)) {
        if (KEY_FILE.test(rel)) throw new HistoryStop("binary_key_file");
        if (b.data.length > limits.blobBytes && !MEDIA_FILE.test(rel)) { skippedLarge++; return; }
        skippedBinary++; return;
      }
      if (b.data.length > limits.blobBytes) { skippedLarge++; return; }
      sizes.set(oid, b.data.length);
      blobCount++;
      if (take) { await take({ path: rel, text: b.data, commit: currentCommit }); return; }
      kept += b.data.length;
      if (kept > limits.totalBytes) throw new HistoryStop("size_limit");
      blobs.push({ path: rel, text: b.data, commit: currentCommit });
    };
    let currentCommit = null;
    // Two passes: every ref but the stash with data names checked, then what only the stash reaches, names off.
    let namesOn = true;
    const queue = [], seenCommits = new Set();
    const queueTip = async (tip) => {
      const o = await store.read(tip);
      if (!o) return; // a ref to an object that isn't here (a pruned ref): nothing to walk
      let obj = o, depth = 0;
      while (obj.type === "tag" && depth++ < 16) {
        const target = /^object ([0-9a-f]+)$/m.exec(obj.data.toString("latin1", 0, 4096))?.[1];
        obj = target ? (await store.read(target)) ?? { type: "missing" } : { type: "missing" };
        if (obj.type === "commit") queue.push(target);
      }
      if (o.type === "commit") queue.push(tip);
    };
    const drain = async () => {
    while (queue.length) {
      const oid = queue.pop();
      if (seenCommits.has(oid)) continue;
      seenCommits.add(oid);
      if (++commits > limits.commits) throw new HistoryStop("item_limit");
      if (deadline !== null && Date.now() >= deadline) throw new HistoryStop("time_limit");
      const c = await store.read(oid);
      if (!c) { if (shallow.buf) continue; throw new HistoryStop("unreadable"); }
      if (c.type !== "commit") throw new HistoryStop("unreadable");
      const { tree, parents } = parseCommit(c.data, hashLen);
      currentCommit = oid;
      await walkTree(tree, "", onBlob);
      for (const p of parents) queue.push(p);
    }
    };
    for (const tip of tips) if (!stash.has(tip)) await queueTip(tip);
    await drain();
    namesOn = false;
    for (const tip of tips) if (stash.has(tip)) await queueTip(tip);
    await drain();
    if (alt.buf && alt.buf.toString("utf8").trim()) return stop("alternates");
    if (shallow.buf && shallow.buf.toString("utf8").trim()) return stop("shallow");
    // every commit walked: a large blob skipped for the secret scan had its name checked first
    if (skippedLarge) return { ...stop("size_limit"), namesComplete: true };
    return { status: commits ? "ok" : "empty", reason: null, blobs, blobCount, commits, skippedBinary, dataPaths, namesComplete: true };
  } catch (err) {
    if (err instanceof HistoryStop) return stop(err.reason);
    return result("failed", "unreadable", { blobs, blobCount, commits, skippedBinary });
  }
}
