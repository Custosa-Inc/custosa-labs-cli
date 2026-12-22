import { readFileSync } from "node:fs";

/* Patterns and enums copied from the fact document contract, so the tool refuses what the evaluator would refuse.
 * The source is the evaluator's contracts folder, and SOURCE_COMMIT is the evaluator commit the fact schema was last
 * copied from. The package ships both schemas in ./contracts/ (validated with ajv in ./schema.mjs); the test fixtures
 * hold copies (test/fixtures/contracts/*.json, named by the commit each came from) and inspector-factdoc.test.mjs
 * compares them. When the contract changes, refresh ./contracts/, the fixtures and this file together. */

export const SOURCE_COMMIT = "9999d46a3027d9776b6e9222c523ff432099f29c";

/* T29 CD1: core's closed lists and patterns, from its generated enums.json (scripts/build_enums.py from enums.py),
 * a ruleset contract that sync-rules.mjs copies to ./contracts/ with the schemas, so the ruleset id covers it. The tool
 * reads these instead of keeping its own copies (test/t29-cd1-contract-drift.test.mjs). */
const ENUMS = JSON.parse(readFileSync(new URL("./contracts/enums.json", import.meta.url), "utf8"));
const bad = (name) => new Error(`contracts/enums.json: bad ${name}`);
const nonEmpty = (x) => typeof x === "string" && x.length > 0;
// A list: non-empty, of distinct non-empty strings (T29-P1-C1029).
const list = (name) => {
  const v = ENUMS[name];
  if (!Array.isArray(v) || !v.length || !v.every((x) => nonEmpty(x)) || new Set(v).size !== v.length) throw bad(name);
  return Object.freeze([...v]);
};
// A cap (a MAX_ name): a positive safe integer (T29-P1-C1029).
const cap = (name) => {
  const v = ENUMS[name];
  if (!Number.isSafeInteger(v) || v < 1) throw bad(name);
  return v;
};
/* A pattern's body (between its ^ and $) has no | outside a group or a class: "^a|b$" starts with ^ and ends with $
 * but is anchored only on each side, so as a practice id it matched "zzz b" (C1773 low 1). Escapes are skipped. */
const topLevelBar = (body) => {
  let depth = 0;
  let inClass = false;
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c === "\\") { i++; continue; }
    if (inClass) { if (c === "]") inClass = false; continue; }
    if (c === "[") inClass = true;
    else if (c === "(") depth++;
    else if (c === ")") depth--;
    else if (c === "|" && depth === 0) return true;
  }
  return false;
};
/* A pattern must be anchored at both ends and compile with the u flag, as ajv and the tool use it (C1752 low 1): it
 * starts with ^, ends with a $ that isn't escaped, and has no top-level | (C1773 low 1). */
const text = (name) => {
  const v = ENUMS[name];
  if (!nonEmpty(v) || !v.startsWith("^") || !v.endsWith("$")) throw bad(name);
  const body = v.slice(1, -1);
  if ((body.match(/\\*$/)[0].length % 2) === 1 || topLevelBar(body)) throw bad(name);
  try { new RegExp(v, "u"); } catch { throw bad(name); }
  return v;
};
/* [[bucket, [prefix, ...]], ...]: each bucket a distinct non-empty string, each with a non-empty list of them.
 * catalogfacts.mjs compares the trimmed, case-folded name, so a prefix must already be trimmed and lower case or it
 * could never match, and other and none are its two fallback buckets, so no bucket takes either name (C1773 low 2). */
const FALLBACK_BUCKETS = new Set(["other", "none"]);
const prefix = (x) => nonEmpty(x) && x === x.trim().toLowerCase();
const pairs = (name) => {
  const v = ENUMS[name];
  const ok = Array.isArray(v) && v.length > 0 && v.every((p) => Array.isArray(p) && p.length === 2 && nonEmpty(p[0])
    && !FALLBACK_BUCKETS.has(p[0]) && Array.isArray(p[1]) && p[1].length > 0 && p[1].every(prefix));
  if (!ok || new Set(v.map((p) => p[0])).size !== v.length) throw bad(name);
  return Object.freeze(v.map(([bucket, prefixes]) => Object.freeze([bucket, Object.freeze([...prefixes])])));
};
export const REASON_CODES = list("REASON_CODES");      // the generic codes, then the practice codes sorted
export const ROW_OUTCOMES = list("ROW_OUTCOMES");
export const ROW_NA_CODES = list("ROW_NA_CODES");      // the codes a not_applicable row takes (T29-P1-C670 item 2)
export const CONCERN_CATEGORIES = list("CONCERN_CATEGORIES");
export const CONCERN_AREAS = list("CONCERN_AREAS");
export const CONCERN_FILE_KINDS = list("CONCERN_FILE_KINDS");
export const CONCERN_OPTIONS = list("CONCERN_OPTIONS");
export const CONCERN_ID = text("CONCERN_ID_PATTERN");
export const DECIDER_ROLES = list("DECIDER_ROLES");    // who decided: one of these roles, or DECIDER_LOCAL
export const DECIDER_LOCAL = text("DECIDER_LOCAL_PATTERN");
export const ERROR_CODES = list("ERROR_CODES");        // every error a refusal body can name
export const PRACTICE_ID = text("PRACTICE_ID_PATTERN");
export const NEED = text("NEED_PATTERN");
// One line with at least one character that isn't white space: every note and reason the assistant writes.
export const NON_BLANK_LINE = text("NON_BLANK_LINE_PATTERN");
// T29-P1-C1029 (C1752 low 2): the severities, the goal lists and the caps core checks, once hand copies in tool.mjs.
export const SEVERITIES = list("SEVERITIES");
export const GOALS = list("GOALS");
export const EVALUATION_GOALS = list("EVALUATION_GOALS"); // the goals that take a fact document: check, fix, verify
export const ADVICE_GOALS = list("ADVICE_GOALS");         // the rest: plan, pattern, explain
export const MAX_VERDICT_NOTE = cap("MAX_VERDICT_NOTE");  // a verdict's note
export const MAX_CONCERN_NOTE = cap("MAX_CONCERN_NOTE");  // a concern's note, and an answer's note and second_look reason
export const MAX_STACK_LENGTH = cap("MAX_STACK_LENGTH");
export const STACK = text("STACK_PATTERN");
export const MAX_NEED_LENGTH = cap("MAX_NEED_LENGTH");
export const MAX_ROWS = cap("MAX_ROWS");                  // rows one call takes (request.schema.json rows maxItems)

export const IDENTIFIER = "^[A-Za-z_][A-Za-z0-9_$.\\-]{0,127}$";
export const HASHED_IDENTIFIER = "^u_[0-9a-f]{16}$";
export const PATH = "^(?!/)(?!.*//)(?!.*/$)(?!(?:.*/)?\\.\\.?(?:/|$))[A-Za-z0-9_.@+$\\[\\]()~/-]{1,512}$";
export const PATH_MAX = 512;
export const LOCATION = "^(?!/)(?![^:]*//)(?![^:]*/:)(?!(?:[^:]*/)?\\.\\.?(?:/|:))[A-Za-z0-9_.@+$\\[\\]()~/-]{1,512}:[1-9][0-9]{0,6}(?:-[1-9][0-9]{0,6})?$";
export const LOCATION_MAX = 528;
export const LOCATION_RANGE_MAX = 30; // m - n < 30 and n <= m (the contract says strict intake checks it)
/* T29 NZ3 (T29-P1-C939, owner D8): a here answer to the location question whose code reports a problem has no span
 * limit, on its location and every at span; core uses the same rule. Every other answer keeps LOCATION_RANGE_MAX (only
 * here carries code, and only here and no_subject carry spans). */
export const PROBLEM_LOCATION_CODES = Object.freeze(["control_missing", "control_partial"]);
export const isProblemLocationAnswer = (a) => a?.question_id === "location" && a.answer === LOCATED_ANSWER
  && PROBLEM_LOCATION_CODES.includes(a.code);
// A location answer's code and its other spans (fact schema answers.items code and at).
export const ANSWER_CODE = "^[a-z][a-z0-9_]{0,63}$";
export const SPANS_MAX = 50;
// The id of one of an item's options (enums.OPTION_PATTERN), sent on a person's decision.
export const OPTION = "^[a-z][a-z0-9_]{0,63}$";
export const SEARCHED_MAX = 20; // a verdict's searched entries (enums.MAX_SEARCHED)
export const SEARCHED_ROOTS_MAX = 20; // repository paths per searched entry (enums.MAX_SEARCHED_ROOTS)
export const OBJECT_ID = "^[a-z0-9][a-z0-9-]{0,63}(?:@[A-Za-z0-9_.@:+$\\[\\]()~/-]{1,512})?$"; // v1.1: the object may hold @ and :
export const OBJECT_ID_MAX = 577;
export const SESSION = "^ps_[A-Za-z0-9_-]{22}$";

export const QUESTION_IDS = Object.freeze(["purpose","staff_access","location","person_confirmation"]);
export const ANSWERS = Object.freeze(["phi","workforce","organization","lookup","technical","secret","not_sure","no_staff_access","admin_app","support_tool","direct_database","reporting","here","not_present","not_found","no_subject","confirmed","not_confirmed","declined"]);
/* The answers each question takes. */
export const ANSWERS_BY_QUESTION = Object.freeze({
  purpose: Object.freeze(["phi","workforce","organization","lookup","technical","secret","not_sure"]),
  staff_access: Object.freeze(["no_staff_access","admin_app","support_tool","direct_database","reporting","not_sure"]),
  location: Object.freeze(["here","not_present","not_found","no_subject"]),
  person_confirmation: Object.freeze(["confirmed","not_confirmed","declined"]),
});
/* The one answer that carries a location. */
export const LOCATED_ANSWER = "here";
/* The answer that carries only spans (at), never a location or code: the app has nothing the practice is about,
 * shown by the spans read (T29 H2). */
export const NO_SUBJECT_ANSWER = "no_subject";

/* Catalog names (contract v1.1): a name or a part of a schema.name outside PG_NAME is sent hashed (HASHED_IDENTIFIER). */
export const PG_NAME = "^[A-Za-z_][A-Za-z0-9_$\\-]{0,62}$";
export const QUALIFIED_NAME = "^[A-Za-z_][A-Za-z0-9_$\\-]{0,62}\\.[A-Za-z_][A-Za-z0-9_$\\-]{0,62}$";

/* The only queries a catalog replayed from the repo's migrations feeds (enums.REPLAY_QUERY_IDS, T29-P1-C529; not in
 * enums.json, so a test pins this copy to core's enums.py). Core reads every other query of a replay as not run; the
 * replay runs only these (T29 A1 CH-C13-2). */
export const REPLAY_QUERY_IDS = Object.freeze(["rls_status", "rls_policies", "table_grants", "table_columns", "constraints"]);

/* connected_roles application buckets (rule_bundle.md 5.1, enums.CONNECTED_APPLICATION_PREFIXES via enums.json, contract v2.1), in
 * table order: the application_name, trimmed and case folded, takes the first bucket with a matching prefix; empty is
 * none, else other. supabase/auth (GoTrue) names its side connections auth_migrations and auth_indexworker; its main
 * connection sends no name (none) unless a deployment names it gotrue. */
export const CONNECTED_APPLICATION_PREFIXES = pairs("CONNECTED_APPLICATION_PREFIXES");
