/* T29-P1-C192 item 3 (P2 C198 item 1): a person question or a fix that names a handler names it by its 64-hex id
 * (rule_bundle.md 3.3, an HMAC over its path, name and place), which nobody can read: 405 of 2,081 decisions on the 20
 * sweep repos. The check's own handler map (factdoc.handlerMap: id -> {path, name, line}) is kept on this machine for
 * each session, and an answer shown to the assistant names each handler it knows as "GET at src/app/x/route.ts:6".
 * Nothing new is sent, and the map never leaves this process.
 * - Only prose is rewritten. A field the assistant sends back (an object or finding id, a session, a select) keeps
 *   the id as core wrote it, so every later call still names the same object.
 * - An id the map doesn't hold (the map stops at the check's deadline) stays as it is.
 * - The answer stays under the client's limit: if the names would take it past CLIENT_OUTPUT_CHARS less NOTE_ROOM,
 *   it is shown as core wrote it.
 *
 * T29-P1-C918 item 5 (CN12; P5 C73 finding 15): a catalog name outside pg_name ("Anyone can update") is sent hashed,
 * u_<16 hex>, and core's prose names it so. The catalog's own record of the names it hashed in the run
 * (catalogfacts.mjs toFactCatalog names) is kept the same way, and prose shows "Anyone can update (u_<16 hex>)", the
 * hash kept beside it so it still matches the ids the assistant sends back. A name the value screen holds, that looks
 * like a secret, or that can't be shown on one line stays hashed (localName). Nothing new is sent.
 * CN12b (P3 T29-P3-C1469 low 1): a quoted name may hold Markdown or HTML, so the report shows each local name in a code
 * span (report.mjs), and a name with a format character (\p{Cf}) stays hashed. */
import { CLIENT_OUTPUT_CHARS } from "./concerns.mjs";
import { holdsRecordValue, holdsSecret } from "./ids.mjs";

const NOTE_ROOM = 2_000;
const HANDLER_ID = /(?<![0-9a-f])(?:([a-z0-9][a-z0-9-]{0,63})@)?([0-9a-f]{64})(?![0-9a-f])/g;
// Keys whose values the assistant echoes back, or that core matches on: never rewritten.
const KEPT_KEY = /(?:^|_)(?:id|ids|session|select|object|objects|finding|findings|handler|fingerprint|digest|key|ref|refs)$/;

/* "GET at src/app/x/route.ts:6"; a handler with no name is "a handler at <path>:<line>". */
export function handlerLabel(entry) {
  if (!entry || typeof entry.path !== "string" || !Number.isInteger(entry.line)) return null;
  return `${typeof entry.name === "string" && entry.name ? entry.name : "a handler"} at ${entry.path}:${entry.line}`;
}

const HASHED_NAME = /(?<![0-9A-Za-z_])u_[0-9a-f]{16}(?![0-9A-Za-z_])/g;
// One line of plain text: no control characters, line or paragraph separators, backticks or table bars.
const ONE_LINE = /^[^\u0000-\u001f\u007f-\u009f\u2028\u2029`|]{1,200}$/;
// No format character either (P3 T29-P3-C1469 low 1): U+202E turns the text around it, U+200B and U+FEFF hide inside a
// name that then reads like another one. Such a name stays hashed.
const FORMAT_CHAR = /\p{Cf}/u;

/* The real name behind a hashed one, when it may be shown on this computer: one plain line that the value screen
 * passes and that doesn't look like a secret; else null (the hash stays). */
export function localName(names, hash) {
  const name = names && typeof names.get === "function" ? names.get(hash) : undefined;
  if (typeof name !== "string" || !ONE_LINE.test(name) || FORMAT_CHAR.test(name) || name.trim() !== name) return null;
  return holdsRecordValue(name) || holdsSecret(name) ? null : name;
}

/* `text` with each hashed name `names` holds shown as "<name> (u_<16 hex>)". With spans (the answer to the
 * assistant, P3 T29-P3-C1481 low 1), a hash outside backticks gets "`<name> (u_<16 hex>)`", so a name like
 * "<img src=...>" or "[x](url)" is never live Markdown or HTML if the assistant echoes it; a hash already inside a
 * span (an odd count of backticks before it) stays in that one. A name never holds a backtick (ONE_LINE). The report
 * calls it without spans: its code() puts the whole text in one span. */
export function withLocalNames(text, names, { spans = false } = {}) {
  if (typeof text !== "string" || !names || !names.size) return text;
  return text.replace(HASHED_NAME, (hash, at) => {
    const name = localName(names, hash);
    if (name === null) return hash;
    const inSpan = (text.slice(0, at).match(/`/g) || []).length % 2 === 1;
    return spans && !inSpan ? `\`${name} (${hash})\`` : `${name} (${hash})`;
  });
}

function rewriteText(text, handlers, names) {
  // `practice@<id>` keeps its practice in front (P3 T29-C280 low 1): "authz-every-handler: GET at src/x.ts:6"
  const named = handlers ? text.replace(HANDLER_ID, (whole, practice, id) => {
    const label = handlerLabel(handlers[id]);
    return label === null ? whole : practice ? `${practice}: ${label}` : label;
  }) : text;
  return withLocalNames(named, names, { spans: true });
}

function walk(value, handlers, names, key) {
  if (typeof value === "string") return key !== null && KEPT_KEY.test(key) ? value : rewriteText(value, handlers, names);
  if (Array.isArray(value)) {
    // a list under a kept key (finding_ids) is kept whole; a list of objects is walked
    return value.map((v) => (typeof v === "string" && key !== null && KEPT_KEY.test(key) ? v : walk(v, handlers, names, typeof v === "string" ? key : null)));
  }
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = walk(v, handlers, names, k);
    return out;
  }
  return value;
}

/** `answer` with each handler id in its prose named from `handlers` (id -> {path, name, line}), and each hashed
 * catalog name from `names` (u_<16 hex> -> name, CN12); the same object when there is nothing to name or the names
 * don't fit. */
export function withHandlerNames(answer, handlers, names = null) {
  const anyHandlers = Boolean(handlers && Object.keys(handlers).length);
  const anyNames = Boolean(names && names.size);
  if (!answer || typeof answer !== "object" || (!anyHandlers && !anyNames)) return answer;
  const out = walk(answer, anyHandlers ? handlers : null, anyNames ? names : null, null);
  const size = JSON.stringify(out).length;
  if (size === JSON.stringify(answer).length && JSON.stringify(out) === JSON.stringify(answer)) return answer;
  return size > CLIENT_OUTPUT_CHARS - NOTE_ROOM ? answer : out;
}
