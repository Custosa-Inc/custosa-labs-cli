/* The note screen in check_schema (screening design §4, §8, §13 items 8 and 18).
 *
 * Before anything is sent, each verdict and concern note is screened with screen.mjs on the snapshot ids of the first
 * root's fact document, with the session's previous accepted note in front of it (§13 item 18). A refused call sends
 * nothing: the refusal names each refused note and its rule ids, never the note. A session has MAX_REFUSED_CALLS
 * refused calls; after that, each note still refused is withheld: the item goes out with note_withheld: true in place
 * of the note, and the note is kept only in withheld.jsonl in the state folder (withheld.mjs). The counts and the previous note are kept
 * in memory by session, never in .custosa/state.json (§13 item 8), at most MAX_NOTE_SESSIONS sessions.
 *
 * makeNoteScreen(rules) -> screenNotes(args, document, {session, root, now})
 *   -> {refused: [{field, rules}], left} | {args, withheld: [{field, rules}], commit}
 *   args is the call's own when nothing is withheld, else a copy with each withheld note replaced. T29-P3-C1485 med 1:
 *   the previous note is the last note really sent, and a withheld note is kept only for a call that goes out, so
 *   neither moves until the caller runs commit(now), right before it sends (after the person's yes to a fix).
 *   T29-P3-C1495 med 1: commit() screens the same notes again on the session's state as it is then, and returns
 *   {refused, left} or {args, withheld} from that screen; the caller sends commit's args, or nothing on a refusal. */
import { screenRaw } from "../screen.mjs";
import { LOCATION } from "./contracts.mjs";
import { snapshotIds } from "./snapshot.mjs";
import { keepWithheld } from "./withheld.mjs";

export const MAX_REFUSED_CALLS = 2;
export const MAX_NOTE_SESSIONS = 100;

/* The notes a call carries, in the order they are screened: verdicts, then concerns. */
function notesOf(args) {
  const out = [];
  for (const [kind, items] of [["verdicts", args.verdicts], ["concerns", args.concerns]]) {
    for (const [i, item] of (Array.isArray(items) ? items : []).entries()) {
      if (typeof item?.note === "string" && item.note_kept_local !== true) out.push({ kind, i, field: `${kind}[${i}].note`, note: item.note, practice_id: item.practice_id });
    }
  }
  return out;
}

const withheldItem = ({ note, ...item }) => ({ ...item, note_withheld: true });

export function makeNoteScreen(rules) {
  const sessions = new Map(); // key -> {refused, previous}
  const stateOf = (key) => {
    const state = sessions.get(key) ?? { refused: 0, previous: null };
    sessions.delete(key);
    sessions.set(key, state);
    while (sessions.size > MAX_NOTE_SESSIONS) sessions.delete(sessions.keys().next().value);
    return state;
  };
  /* One screen of the call's notes against the session's note state as it is now. A refusal uses one of the session's
   * refused calls; only a screen for sending (send true) moves the previous note and keeps withheld notes. */
  function screenOnce(args, notes, ids, { session, root, now }, send) {
    const state = stateOf(session ?? `root:${root}`);
    let previous = state.previous;
    const refused = [];
    for (const n of notes) {
      const { decision, hits } = screenRaw(n.note, ids, rules, previous);
      if (decision === "pass") { previous = n.note; continue; }
      refused.push({ ...n, rules: [...new Set(hits.map((h) => h.rule))] });
    }
    if (refused.length && state.refused < MAX_REFUSED_CALLS) {
      state.refused += 1;
      return { refused: refused.map(({ field, rules: r }) => ({ field, rules: r })), left: MAX_REFUSED_CALLS - state.refused };
    }
    if (send) {
      state.previous = previous;
      if (refused.length) keepWithheld(root, refused.map((r) => ({ session, field: r.field, ...(r.practice_id ? { practice_id: r.practice_id } : {}),
        rules: r.rules, note: r.note })), { now });
    }
    if (!refused.length) return { args, withheld: [] };
    const out = { ...args };
    for (const kind of ["verdicts", "concerns"]) {
      const mine = refused.filter((r) => r.kind === kind);
      if (mine.length) out[kind] = args[kind].map((item, i) => (mine.some((r) => r.i === i) ? withheldItem(item) : item));
    }
    return { args: out, withheld: refused.map(({ field, rules: r }) => ({ field, rules: r })) };
  }
  return function screenNotes(args, document, { session = null, root = null, now = Date.now() } = {}) {
    const notes = notesOf(args);
    if (!notes.length) return { args, withheld: [], commit: () => ({ args, withheld: [] }) };
    const ids = [...snapshotIds(document)];
    const first = screenOnce(args, notes, ids, { session, root, now }, false);
    if (first.refused) return first;
    // T29-P3-C1495 med 1: the screen for sending runs again on the session's state at send time, so a note sent by
    // another call while this one waited (the person's yes to a fix) is paired with this call's notes.
    return { ...first, commit: (at = now) => screenOnce(args, notes, ids, { session, root, now: at }, true) };
  };
}

/* T28-P1-C3: the file refs (a path, or path:line) of the call's verdicts and concerns that none of the documents' snapshot
 * ids name, in order: {field, why}, why line_uncited when the path alone is an id (the document names the file but cites
 * no such line) and not_read otherwise. Object ids (with "@"), practice ids and names without "/" or a line are left to
 * the evaluator's own binding. A line or a narrower range inside a range a document cites is cited (T29-P1-C7 rank 6).
 * Never the ref itself. */
const LINE = /:[1-9][0-9]{0,6}(?:-[1-9][0-9]{0,6})?$/;
const SPAN = /^(.*):([1-9][0-9]{0,6})(?:-([1-9][0-9]{0,6}))?$/;
/* T29-P1-C7 rank 6: path -> [[start, end]] of every line or range the documents cite, so a ref to a line or a narrower
 * range inside one is a line the check itself cited (core api._cited_spans reads the same). */
function citedSpans(ids) {
  const spans = new Map();
  for (const id of ids) {
    const m = SPAN.exec(id);
    if (!m) continue;
    const start = Number(m[2]), end = m[3] === undefined ? start : Number(m[3]);
    if (!spans.has(m[1])) spans.set(m[1], []);
    spans.get(m[1]).push([start, end]);
  }
  return spans;
}
/* T29-P2-C44 low 3: a ref is read as a span only when it is a contract location, as core's _inside_cited applies
 * _LOCATION first; a path the contract refuses (an absolute path, "..", a space) never binds as cited. */
const LOCATION_RE = new RegExp(LOCATION);
const insideCited = (ref, spans) => {
  if (!LOCATION_RE.test(ref)) return false;
  const m = SPAN.exec(ref);
  if (!m) return false;
  const start = Number(m[2]), end = m[3] === undefined ? start : Number(m[3]);
  return start <= end && (spans.get(m[1]) ?? []).some(([s, e]) => s <= start && end <= e);
};
/* T29-P2-C785: `walked` (the first root's walk, path -> the name as the check sends it) lets a review fail name a line in
 * a file the document never names: with the rules off it names almost no code file. Only a walked file sent as
 * written, on a fail verdict's forward location; core takes it on a review practice only. */
export function refsRefused(args, documents, walked = null) {
  // T29-P2-C788 low, T29-P1-C583 item 2: a file whose name the check hashes is named in its sent (hashed) form, as
  // ownFindingsRefused takes it
  const sentForms = new Set(walked?.values() ?? []);
  const ids = new Set();
  for (const d of documents) for (const id of snapshotIds(d)) ids.add(id);
  const spans = citedSpans(ids);
  const out = [];
  for (const kind of ["verdicts", "concerns"]) {
    for (const [i, item] of (Array.isArray(args[kind]) ? args[kind] : []).entries()) {
      for (const [j, ref] of (Array.isArray(item?.refs) ? item.refs : []).entries()) {
        if (typeof ref !== "string" || ref.includes("@") || ids.has(ref) || insideCited(ref, spans)) continue;
        const line = LINE.exec(ref);
        if (!line && !ref.includes("/")) continue;
        const path = line && LOCATION_RE.test(ref) ? ref.slice(0, line.index) : null; // as core's _bind_refs
        // T29-P1-C578, C860: a fail verdict names where the assistant found a review line's problem, a line the check
        // may never cite; core takes it on a review practice only (api._found_line) and refuses the rest as before
        if (kind === "verdicts" && item?.state === "fail" && path !== null && ids.has(path)) continue;
        const plain = path !== null && walked?.has(path.normalize("NFC"));
        if (kind === "verdicts" && item?.state === "fail" && path !== null && (plain || sentForms.has(path))) {
          const m = SPAN.exec(ref);
          const backwards = m[3] !== undefined && Number(m[3]) < Number(m[2]);
          const hashedName = plain && walked.get(path.normalize("NFC")) !== path && !sentForms.has(path);
          const why = hashedName ? "name_hashed" : backwards ? "range_backwards" : null;
          if (why === null) continue;
          out.push({ field: `${kind}[${i}].refs[${j}]`, why });
          continue;
        }
        out.push({ field: `${kind}[${i}].refs[${j}]`, why: path !== null && ids.has(path) ? "line_uncited" : "not_read" });
      }
    }
  }
  return out;
}
