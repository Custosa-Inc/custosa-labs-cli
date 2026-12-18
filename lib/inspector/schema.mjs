/* The contract's two JSON Schemas, shipped in the package (./contracts/, copied from the evaluator; see
 * contracts.mjs for the commit), compiled once with ajv's draft 2020-12 build.
 *
 * validateFactDocument(doc) -> null | {at, keyword}   the first refusal, as a JSON pointer (keys and indexes only)
 * validateResponse(body)    -> null | {at, keyword}
 * subValidator(pointer)     -> ajv validate function for a part of the fact schema ("#/$defs/row_roles", ...)
 * FACT_SCHEMA, RESPONSE_SCHEMA: the parsed schemas. */
import { readFileSync } from "node:fs";
import Ajv2020Module from "ajv/dist/2020.js";

const Ajv2020 = Ajv2020Module.default ?? Ajv2020Module;
const load = (name) => JSON.parse(readFileSync(new URL(`./contracts/${name}`, import.meta.url), "utf8"));

export const FACT_SCHEMA = load("fact_document.schema.json");
export const RESPONSE_SCHEMA = load("response.schema.json");

const ajv = new Ajv2020({ strict: false, allErrors: false });
ajv.addSchema(FACT_SCHEMA);
ajv.addSchema(RESPONSE_SCHEMA);
const factValidator = ajv.getSchema(FACT_SCHEMA.$id);
const responseValidator = ajv.getSchema(RESPONSE_SCHEMA.$id);

const first = (validate) => {
  const [e] = validate.errors ?? [];
  return { at: e ? e.instancePath : "", keyword: e ? e.keyword : "unknown" };
};

export function validateFactDocument(doc) {
  return factValidator(doc) ? null : first(factValidator);
}

/* T29 ER1 r2 (T29-P1-C1003): the whole schema is the gate. When it refuses, the error is reported from the branch the
 * reply's own discriminator picks (op: a findings reply, error: an error reply), so a failure deep inside a finding
 * names its place instead of the top oneOf's first branch ("" required). Any other reply keeps the whole schema's
 * first error. */
const branchValidator = (name) => ajv.getSchema(`${RESPONSE_SCHEMA.$id}#/$defs/${name}`);
const BRANCHES = [["op", branchValidator("findings_response")], ["error", branchValidator("error_response")]];

/* T29 ER1 r3 (T29-P2-C1536 low 1): a findings record is an anyOf of the short line (first) and the record line, so a
 * break deep in a record line came out as the short line's error at the record ("evidence" required). A record whose
 * findings is a list is a record line: its error is reported from that branch, at the field. */
const RECORDS = "#/$defs/findings_response/properties/practices/items/properties/records/items/anyOf";
const RECORD_LINE = ajv.getSchema(`${RESPONSE_SCHEMA.$id}${RECORDS}/1`);
const SHORT = ajv.getSchema(`${RESPONSE_SCHEMA.$id}${RECORDS}/0`);
const RECORD_AT = /^\/practices\/(\d+)\/records\/(\d+)(?:\/|$)/;

function recordError(body, err) {
  const got = RECORD_AT.exec(err.at);
  const rec = got ? body.practices?.[Number(got[1])]?.records?.[Number(got[2])] : undefined;
  if (!rec || typeof rec !== "object") return err;
  const line = Array.isArray(rec.findings) ? RECORD_LINE : SHORT;
  if (line(rec)) return err;
  const own = first(line);
  return { at: `/practices/${got[1]}/records/${got[2]}${own.at}`, keyword: own.keyword };
}

export function validateResponse(body) {
  if (responseValidator(body)) return null;
  const own = body && typeof body === "object" && !Array.isArray(body)
    ? BRANCHES.find(([key]) => Object.hasOwn(body, key))?.[1] : undefined;
  if (own && !own(body)) return own === BRANCHES[0][1] ? recordError(body, first(own)) : first(own);
  return first(responseValidator);
}

const cache = new Map();
export function subValidator(pointer) {
  if (!cache.has(pointer)) {
    const v = ajv.getSchema(`${FACT_SCHEMA.$id}${pointer}`);
    if (!v) throw new Error(`no such part of the fact schema: ${pointer}`);
    cache.set(pointer, v);
  }
  return cache.get(pointer);
}
