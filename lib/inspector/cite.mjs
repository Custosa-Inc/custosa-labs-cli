/* T29 line item h, h2 (T29-P3-C85, decided in C87; P2 C63 point 2): the inspector's check of the citation the
 * assistant gives for a fact. The fact document carries only the result (cited_facts[].cite: ok, failed or none) and,
 * for ok, the file and line; the token never leaves the machine.
 *
 * ok needs all of: a file this root's walk listed (`files`, the walk's own entries by path, looked up NFC-normalised
 * and read by their disk form, as factdoc's answers are), read through readWalked (a regular file, no symlink, its
 * realpath inside the root, no larger than the walk reads); text with no NUL byte; a line number that is a whole number
 * from 1 to the line count, lines counted on \n alone with one CR before it stripped (U+2028, U+0085 and a form feed
 * are not line breaks here, as they are not in an editor); a file with no lone CR (one not before \n: old Mac line ends,
 * which would make the file one line here and so let a token match anywhere; T29-P1-C73); and a token of at least
 * MIN_CITE_TOKEN_CHARS characters other than white space (T29 A1 CH-C10-2: three spaces are on any indented line),
 * with no CR or LF, found on that line. Anything else given is failed. No citation (no file) is none.
 *
 * A path leaves the machine only through ids.sentPath, as every walked path does, so a name-like folder or file name is
 * hashed. */
import { readFileSync } from "node:fs";
import { plainNamePart, sentPath } from "./ids.mjs";
import { readWalked } from "./walkread.mjs";

export const MIN_CITE_TOKEN_CHARS = 3; // core enums.MIN_CITE_TOKEN_CHARS
export const CITE_MAX_BYTES = 2_000_000; // the walk's own maxBytes (files.mjs walk), so a cited file is one it reads

/* The lines of `text` as an editor counts them: split on \n, each line's trailing \r dropped. */
export function citeLines(text) {
  return text.split("\n").map((line) => (line.endsWith("\r") ? line.slice(0, -1) : line));
}

/* The walk's entry for a path the assistant gave, or null. */
const walkedFile = (files, path) => (typeof path === "string" ? files.get(path.normalize("NFC")) ?? null : null);

const LONE_CR = /\r(?!\n)/;

/* The cited file's lines, or null when it can't be read as text or has a lone CR. `cache` (path -> lines) is one
 * call's, so a file many records cite is read once. */
async function fileLines(root, f, cache = null) {
  if (cache?.has(f.path)) return cache.get(f.path);
  const read = await readWalked(root, f.disk ?? f.path, CITE_MAX_BYTES);
  const text = read.buf && !read.buf.includes(0) ? read.buf.toString("utf8") : null;
  const lines = text === null || LONE_CR.test(text) ? null : citeLines(text);
  cache?.set(f.path, lines);
  return lines;
}

/* -> {cite: "ok" | "failed" | "none", file} with the walk's entry for ok. */
export async function checkCitation(root, files, cite, cache = null) {
  if (!cite || typeof cite !== "object" || cite.file === undefined || cite.file === null) return { cite: "none" };
  const { line, token } = cite;
  const f = walkedFile(files, cite.file);
  if (!f) return { cite: "failed" };
  if (!Number.isInteger(line) || line < 1) return { cite: "failed" };
  if (typeof token !== "string" || [...token.replace(/\s/gu, "")].length < MIN_CITE_TOKEN_CHARS || /[\r\n]/.test(token)) {
    return { cite: "failed" };
  }
  const lines = await fileLines(root, f, cache);
  if (!lines || line > lines.length) return { cite: "failed" };
  return lines[line - 1].includes(token) ? { cite: "ok", file: f } : { cite: "failed" };
}

/* T29-P1-C189 item 1: a write_fields parser fact of strips_unknown_keys may be cited outside the handler (the schema
 * usually sits at module level), and core then reads it anywhere in the candidate's own file. So a cite in that file
 * stays ok only when it names the schema the handler parses. The handler's lines run from the candidate's line to the
 * data_shape cite's line.
 * - A cited line that itself keeps unknown keys (.passthrough(, .catchall(, .loose(, z.looseObject(, extra="allow",
 *   Extra.allow, .unknown(true)) is failed, wherever it sits.
 * - Inside the handler, the cite stays ok (an inline schema, or the parse call).
 * - Outside it, the cited line must build a schema (z, v, yup or Joi object or strictObject, or a class) and declare a
 *   name (const, let, var, class, interface, type or function X, or a bare X = at the line start); and of the names
 *   this file's schema-building lines declare, the handler's lines (comments dropped) must use that one and no other.
 *   So an alias line (const Input = Base), a second schema the handler also parses (P2 T29-C199 med 2), and a name
 *   seen only in a comment (low 1) are failed: the fact is not usable and the candidate holds.
 * - P2 T29-C203: a Python model keeps unknown keys when its class body says so (model_config extra="allow", a v1
 *   class Config with Extra.allow; its header may run over several lines, C205), and a handler line that uses the cited name and makes it loose there
 *   (Input.passthrough().parse(...), on one line or over a call chain) fails the cite, inside the handler too.
 * keeps_unknown_keys only decides toward fail, so it is not checked. A cite in another file (a schema imported from
 * elsewhere) is left as it is: core holds it, since only the candidate's own file counts there. Every rule here only
 * moves a cite toward failed. Named limit: a handler that names one schema and parses another declared elsewhere. */
const DECLARES = [/(?:^|[^\w$.])(?:const|let|var|class|interface|type|function)\s+([A-Za-z_$][\w$]*)/,
  /^\s*(?:export\s+)?([A-Za-z_$][\w$]*)\s*(?::[^=]*)?=(?![=>])/];
const BUILDS = [/\b(?:z|v|yup|Yup|Joi|joi)\s*\.\s*(?:object|strictObject)\s*\(|\byup\.looseObject\(/, /(?:^|[^\w$.])class\s+[A-Za-z_$]/];
// T29 A1 CH-C10-2: pydantic v2 also takes model_config as a plain dict ({"extra": "allow"}).
const KEEPS = /\.\s*(?:passthrough|catchall|loose|looseObject)\s*\(|\bz\s*\.\s*looseObject\s*\(|\bextra\s*=\s*["']allow["']|["']extra["']\s*:\s*["']allow["']|\bExtra\.allow\b|\.\s*unknown\s*\((?!\s*false\s*[,)])|(?<![\w$.])looseObject\s*\(|\bobjectWithRest\s*\(|\ballowUnknown\b(?!["']?\s*:\s*false\b)/;
/* A schema that takes any key by itself: z.record(...) unless its keys are listed there, z.any() and the like. One that
 * a .pipe follows, or a .transform that parses, gives what that makes, and so does one inside valibot's pipe(...). */
const TAKES_ANY = /(?:^|[=(,[?:|&>]|\b(?:await|return))\s*(?:(?:(?:zod|z|v|valibot|yup|Yup|Joi|joi)\s*\.\s*)?(?:record(?!\s*\(\s*z\s*\.\s*(?:enum|nativeEnum|literal)\s*\()|looseRecord)\s*[(<]|(?<!\bpipe\s*\(\s*)(?:(?:zod|z|v|valibot|yup|Yup|Joi|joi)\s*\.\s*(?:any|unknown|mixed|custom|json)\s*[(<]|(?:any|unknown|mixed)\s*\(\s*\))(?!(?:[^()]*\))?\s*\.\s*(?:pipe\b|transform\s*\((?:(?:[^()]|\([^()]{0,200}\)){0,300}\)\s*\.\s*pipe\b|(?:[^()]|\([^()]{0,200}\)){0,300}(?<!\bJSON)\.\s*(?:safeParse|parse|validate)(?:Async|Sync)?\s*\())))/;
const MAY_TAKE_ANY = /\b(?:record|looseRecord|any|unknown|mixed|custom|json)\s*[(<]/;
const escapeRe = (s) => s.replace(/[$]/g, "\\$&");
const builds = (line) => BUILDS.some((re) => re.test(line));
/* A line without its comments: // to the end and one-line block comments, outside quotes (T29 A1 CH-C10-2: a
 * "https://..." string used to cut the line, and a .passthrough() after it with it) and outside a regex literal, whose
 * \/\/ did the same; a whole-line # comment. A quote or a regex left open runs to the end of the line. */
const REGEX_AFTER = /(?:^|[(,=:[!&|?{};>]|(?:^|[^\w$.])(?:return|case|typeof|await|yield))\s*$/;
function code(line) {
  let done = ""; // what is before `out`, set aside so that a long line's many slashes do not each copy it
  let out = "";
  let quote = null;
  for (let i = 0; i < line.length; i += 1) {
    const c = line[i];
    if (quote) {
      out += c;
      if (c === "\\" && i + 1 < line.length) { out += line[i + 1]; i += 1; } else if (c === quote) quote = null;
      continue;
    }
    if (c === "/" && line[i + 1] === "/") break;
    if (c === "/" && line[i + 1] === "*") {
      const end = line.indexOf("*/", i + 2);
      if (end < 0) break;
      i = end + 1;
      continue;
    }
    if (c === "/" && out.length > 4_000) { done += out.slice(0, -40); out = out.slice(-40); }
    if (c === "/" && REGEX_AFTER.test(out.slice(-40))) {
      const end = literalEnd(line, i);
      if (end < 0) { out += line.slice(i); break; }
      out += line.slice(i, end + 1);
      i = end;
      continue;
    }
    if (c === '"' || c === "'" || c === "`") quote = c;
    out += c;
  }
  return (done + out).replace(/^\s*#.*$/, "");
}
/* `lines` with the text of every block comment that runs over lines taken out, the lines kept in place; code() reads one
 * line at a time and can't see them. It must start its line, or stand after a space and a bracket, comma, = or ;. After
 * anything else a slash and a star may be a regex or a glob in a page's text, so that text stays. */
const UNCOMMENTED = new WeakMap();
function withoutBlocks(lines) {
  if (!UNCOMMENTED.has(lines)) UNCOMMENTED.set(lines, lines.some((line) => line.includes("/*")) ? dropBlocks(lines.join("\n")).split("\n") : lines);
  return UNCOMMENTED.get(lines);
}
function dropBlocks(text) {
  let out = "";
  let from = 0;
  let prev = "";
  let noEnd = -1;
  const templates = []; // for each `${` now open, the braces open in it
  for (let i = 0; i < text.length; i += 1) {
    let c = text[i];
    if (/\s/.test(c)) continue;
    if (c === "/" && text[i + 1] === "/") {
      i = (text.indexOf("\n", i) + 1 || text.length + 1) - 1;
      continue;
    }
    if (c === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      if (end < 0) break; // never closed: left as it is
      const comment = text.slice(i, end + 2);
      if (comment.includes("\n") && /(?:^|\n|[()[\]{};,=][ \t])[ \t]*$/.test(text.slice(Math.max(0, i - 200), i))) {
        out += text.slice(from, i) + comment.replace(/[^\n]/g, "");
        from = end + 2;
      }
      i = end + 1;
      continue;
    }
    if (c === "{" && templates.length) templates[templates.length - 1] += 1;
    if (c === "}" && templates.length) {
      if (templates.at(-1) === 0) { templates.pop(); c = "`"; } else templates[templates.length - 1] -= 1;
    }
    if (c === "`") { // to the template's end, or to the code in it
      let k = i + 1;
      while (k < text.length && text[k] !== "`" && !(text[k] === "$" && text[k + 1] === "{")) k += text[k] === "\\" ? 2 : 1;
      if (text[k] === "$") { templates.push(0); k += 1; prev = "{"; } else prev = "literal";
      i = k;
      continue;
    }
    if (c === "'" || c === '"' || (c === "/" && /^[(,=:[!&|?{};>]?$/.test(prev))) {
      const end = i > noEnd ? literalEnd(text, i) : -1;
      if (end >= 0) { i = end; prev = "literal"; continue; }
      if (i > noEnd) noEnd = (text.indexOf("\n", i) + 1 || text.length + 1) - 1;
    }
    prev = c;
  }
  return out + text.slice(from);
}
/* Whether a file writes a name with an escape (allow\u0055nknown), which every check here would read past: in the code,
 * or as a whole string (a key, a quoted method, a package). A string with a space or another such character in it, a
 * regex, and an escape that gives no ASCII letter, digit, _ or $ hide no name. */
const NAME_CHAR = String.raw`(?:24|3\d|[46][1-9a-fA-F]|[57][\daA]|5[fF])`;
const ESCAPED_NAME = new RegExp(String.raw`\\u(?:00${NAME_CHAR}|\{0*${NAME_CHAR}\})`);
// In a string also \x55, an octal \125, a letter that is itself (\U) and a line that goes on after a backslash.
const ESCAPED_STRING = new RegExp(String.raw`(["'${"`"}])[\w$@/.-]*(?:(?:\\u00${NAME_CHAR}|\\u\{0*${NAME_CHAR}\}|\\x${NAME_CHAR}|\\[0-7]{2,3}|\\[ac-eg-mo-qswyzA-Z]|\\\r?\n)[\w$@/.-]*)+\1`);
const HIDES_NAME = new WeakMap(); // a file's lines -> whether it does
function hidesName(lines) {
  if (!HIDES_NAME.has(lines)) {
    const text = lines.some((line) => line.includes("\\")) ? lines.map(code).join("\n") : "";
    // A regex after one of these words is seen as one after an =.
    const plain = () => paired(text.replace(/(?<![\w$.])(?:return|case|typeof|await|yield)(?=\s*\/)/g, "="), true).plain;
    HIDES_NAME.set(lines, ESCAPED_STRING.test(text) || (ESCAPED_NAME.test(text) && ESCAPED_NAME.test(plain())));
  }
  return HIDES_NAME.get(lines);
}
/* A line with no code: blank, a comment, or inside a block comment (a line starting with *). T29 A1 CH-C10-2: a
 * method call after such a line still goes on with the declaration. Reading on only adds text, so only toward failed. */
const noCode = (line) => code(line).trim() === "" || /^\s*\*/.test(line);
/* Whether the first line with code from `k` on goes on with a method call (`.passthrough()`) or the
 * next part of a choice (`? Base`, `: Open`, `|| Open`). */
function goesOn(lines, k) {
  let j = k;
  while (j < lines.length && j < k + 50 && noCode(lines[j])) j += 1;
  return j < lines.length && /^\s*(?:[.?:]|\|\|)/.test(lines[j]);
}
const word = (name) => new RegExp(`(?<![\\w$])${escapeRe(name)}(?![\\w$])`);

/* The cited declaration's text, from its line until its brackets close, and on through lines that go on with a
 * method call (.passthrough() on the line after `})`), at most 200 lines. A schema built over many lines keeps unknown
 * keys when its last line says so. A Python class line (`class NoteIn(BaseModel):`) goes on through its indented body,
 * where `model_config = ConfigDict(extra="allow")` or a v1 `class Config:` with `extra = Extra.allow` sits
 * (P2 T29-C203 med 1). */
const PY_CLASS = /^(\s*)class\s+[A-Za-z_]\w*\s*(?:\(.*\))?\s*:\s*(?:#.*)?$/;
// P2 T29-C205: a header over several lines (`class NoteIn(` / `    BaseModel,` / `):`), as black writes a long one.
const PY_CLASS_OPEN = /^(\s*)class\s+[A-Za-z_]\w*\s*\(/;
function pyHeaderEnd(lines, i) {
  let depth = 0;
  for (let k = i; k < Math.min(lines.length, i + 50); k += 1) {
    const line = lines[k].replace(/#.*$/, "");
    for (const ch of line) {
      if ("([{".includes(ch)) depth += 1;
      else if (")]}".includes(ch)) depth -= 1;
    }
    if (depth <= 0) return /:\s*$/.test(line) ? k : -1;
  }
  return -1;
}
function declarationText(lines, i) {
  const open = PY_CLASS.exec(lines[i]) ? null : PY_CLASS_OPEN.exec(lines[i]);
  const end = open ? pyHeaderEnd(lines, i) : i;
  const py = PY_CLASS.exec(lines[i]) ?? (open && end > i ? open : null);
  if (py) {
    const indent = py[1].length;
    let text = "";
    for (let k = i; k <= end; k += 1) text += `${code(lines[k])}\n`;
    for (let k = end + 1; k < Math.min(lines.length, i + 200); k += 1) {
      if (lines[k].trim() !== "" && lines[k].length - lines[k].trimStart().length <= indent) break;
      text += `${code(lines[k])}\n`;
    }
    return text;
  }
  let depth = 0;
  let text = "";
  for (let k = i; k < Math.min(lines.length, i + 200); k += 1) {
    const line = code(lines[k]);
    text += `${line}\n`;
    for (const ch of line) {
      if ("({[".includes(ch)) depth += 1;
      else if (")}]".includes(ch)) depth = Math.max(0, depth - 1); // not one an earlier line opened
    }
    if (depth <= 0 && !goesOn(lines, k + 1)) break;
  }
  return text;
}

/* A line and the lines after it that go on with a method call (`.passthrough()` on its own line), over lines with no
 * code (T29 A1 CH-C10-2). */
function chainText(lines, k) {
  let text = lines[k];
  for (let j = k + 1; j < Math.min(lines.length, k + 50) && goesOn(lines, j); j += 1) text += `\n${lines[j]}`;
  return text;
}

function declaredName(line) {
  for (const re of DECLARES) {
    const m = re.exec(line);
    if (m) return m[1];
  }
  return null;
}

/* A name this file declares for a schema that keeps unknown keys, whatever builds it (T29 A1F3): z.looseObject(...),
 * Base.passthrough(), a class body with extra="allow", and a name set from one of these (an alias, Loose.extend(...)),
 * unless its last call there closes it (Loose.strict(), Loose.extend(...).strip()). In zod 3 a closing call keeps a
 * .catchall(...), and Joi's .strict() keeps an .unknown(true), so neither is ever closed, in the same value or in the
 * one it starts from (P5 T29-C350); in zod 4 that fails a catchall that was closed, never the other way. The value may
 * start on a line after `=`. A value that starts with a call (withAuth(async (req) => ...)) or a function is not read as a schema, and neither is what a parse
 * gives back (const input = Loose.parse(body)): handlers share such names. */
const OPENS_OR_CLOSES = /\.\s*(?:strict|strip|passthrough|loose|catchall)\s*\(/g;
const STAYS_OPEN = /\.\s*(?:catchall\s*\(|unknown\s*\((?!\s*false\s*[,)]))/;
const PARSED = /\.\s*(?:safeParse|parse|validate)(?:Async|Sync)?\s*\(/;
/* The text outside every bracket, so a method in it is one called on the value itself, and the text inside them. */
function byBrackets(text) {
  let depth = 0;
  let outside = "", inside = "";
  for (const ch of text) {
    if (")]}".includes(ch)) depth = Math.max(0, depth - 1);
    if (depth === 0) outside += ch; else inside += ch;
    if ("([{".includes(ch)) depth += 1;
  }
  return { outside, inside };
}
/* Whether the last call on the value itself that opens or closes it is a closing one. */
const closesLast = (text) => /strict|strip/.test(byBrackets(text).outside.match(OPENS_OR_CLOSES)?.at(-1) ?? "");
/* Where the string, template or regex literal at `i` ends, or -1 when it does not end (on its line, unless a template). */
function literalEnd(text, i) {
  const open = text[i];
  let inClass = false; // a / in a regex's [...] does not end it
  for (let k = i + 1; k < text.length; k += 1) {
    const c = text[k];
    if (c === "\\") k += 1;
    else if (c === "\n" && open !== "`") return -1;
    else if (open === "/" && c === "[") inClass = true;
    else if (open === "/" && c === "]") inClass = false;
    else if (c === open && !inClass) return k;
  }
  return -1;
}
/* `text` with its strings, templates and regexes blanked (`plain`, of the same length), and for each bracket outside
 * them the place of the one it pairs with (`other`, -1 for none). keepCode: a template that may hold code stays. */
function paired(text, keepCode = false) {
  const other = new Int32Array(text.length).fill(-1);
  const open = [];
  let plain = "";
  let from = 0;
  let prev = "";
  let noEnd = -1;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (/\s/.test(c)) continue;
    if (c === "'" || c === '"' || c === "`" || (c === "/" && /^[(,=:[!&|?{};>]?$/.test(prev))) {
      const end = i > noEnd ? literalEnd(text, i) : -1;
      if (end >= 0) {
        const literal = text.slice(i, end + 1);
        plain += text.slice(from, i) + (keepCode && c === "`" && /\$\{|\}/.test(literal) ? literal : literal.replace(/[^\n]/g, " "));
        from = end + 1;
        i = end;
        prev = "literal";
        continue;
      }
      if (i > noEnd) noEnd = c === "`" ? text.length : (text.indexOf("\n", i) + 1 || text.length + 1) - 1;
    }
    if ("([{".includes(c)) open.push(i);
    else if (")]}".includes(c) && open.length) {
      const start = open.pop();
      other[start] = i;
      other[i] = start;
    }
    prev = c;
  }
  return { plain: plain + text.slice(from), other };
}
/* `text` without the bodies in braces of its async functions: a wrapped handler's own schemas are not its value, and a
 * promise is no schema. Any other function in a call may give a schema back, so it is read. */
function withoutAsync(text) {
  if (!/\basync\b/.test(text)) return text;
  const { plain, other } = paired(text);
  let out = "";
  let from = 0;
  for (const m of plain.matchAll(/(?<![\w$.])async\s*(?:function\b[\s*]*[\w$]*\s*)?(?=[(\w$])/g)) {
    if (m.index < from) continue;
    let i = m.index + m[0].length;
    if (plain[i] === "(") {
      if (other[i] < 0) continue;
      i = other[i] + 1;
    }
    const body = /[\w$\s]*(?::[^=;{}()]{0,200})?(?:=>\s*)?(?=\{)/y;
    body.lastIndex = i;
    if (!body.test(plain)) continue;
    const start = body.lastIndex;
    out += text.slice(from, start);
    from = other[start] < 0 ? text.length : other[start] + 1;
  }
  return out + text.slice(from);
}
/* Whether a value takes any key by itself (TAKES_ANY), at the top of it or in a union: not in a field of an object. */
function takesAny(text) {
  if (!MAY_TAKE_ANY.test(text)) return false;
  const { plain, other } = paired(text);
  let out = "";
  let prev = "";
  for (let i = 0; i < plain.length; i += 1) {
    const c = plain[i];
    if (c === "{" && prev !== ")" && prev !== ">") { // not a function's body
      if (other[i] >= 0) i = other[i];
      out += "{}"; // one that never closes (in a comment) hides nothing
    } else out += c;
    if (c.trim() !== "") prev = c;
  }
  return TAKES_ANY.test(out);
}
/* The names passed into a value's calls (Base.merge(Open), z.union([Base, Open]), z.object({ meta: Open })), each as
 * {name, closed}: these schemas decide too, since what they keep comes through (run on zod 3 and 4, Joi, yup and
 * valibot). Every call is read, not a list of them, so one not thought of falls to failed. closed: a closing
 * call follows on the name itself (Open.strict()), or on the value it is merged into (Base.merge(Open).strict()); only
 * merge gives its result the argument's setting for such a call to change, so past any other call the name stays open.
 * Not read: Open.shape and the like (its fields only), a key ({ Open: ... }), a type, a string, and a parse in a call
 * that only tests the value or fills in a missing one (refine((v) => Open.safeParse(v).success)).
 * `field`: the name is in braces, so a field of an object, whose own keys are not the value's.
 * One pass over the text, whatever its nesting. `closed`: the value is closed by whoever led here.
 * `top`: the names outside every call are given too.
 * Named limits: a loose schema that is a field of what .shape was taken from is not seen; a loose value that a later
 * merge with a closed schema closes (Base.merge(Open).merge(Closed)) is failed. */
const FIELDS_ONLY = new Set(["shape", "entries", "fields", "keyof"]);
const ONLY_TESTS = new Set(["refine", "superRefine", "test", "default", "catch"]);
const PARSE_CALL = /^(?:safeParse|parse|validate|isValid)(?:Async|Sync)?$/;
const NOT_A_VALUE = new Set(["as", "typeof", "satisfies", "<"]);
function passedIn(text, closed, top = false) {
  const chains = []; // in text order, so a chain comes after the one whose call it is passed to
  // A bracket: what opened it, the call it belongs to, the name chain now read in it.
  const frames = [{ open: "", call: "", owner: null, tests: false, chain: null, choice: false, field: false }];
  let prev = ""; // the token before
  let noEnd = -1; // a quote or slash with no end on this line: none is looked for again before it is over
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    const frame = frames.at(-1);
    if (/\s/.test(c)) {
      if (c === "\n") { // a line inside a block comment
        const star = /[ \t]*\*[^\n]*/y;
        star.lastIndex = i + 1;
        if (star.test(text)) i = star.lastIndex - 1;
      }
      continue;
    }
    if (c === "'" || c === '"' || c === "`" || (c === "/" && /^[(,=:[!&|?{};>]?$/.test(prev))) {
      const end = i > noEnd ? literalEnd(text, i) : -1;
      if (end >= 0) { i = end; prev = "literal"; frame.chain = null; continue; }
      if (i > noEnd) noEnd = c === "`" ? text.length : (text.indexOf("\n", i) + 1 || text.length + 1) - 1;
    }
    if (/[A-Za-z_$]/.test(c)) {
      const re = /[\w$]+/y;
      re.lastIndex = i;
      const name = re.exec(text)[0];
      i = re.lastIndex - 1;
      if (prev === ".") {
        if (frame.chain) {
          frame.chain.last = name;
          if (FIELDS_ONLY.has(name) || (frame.tests && PARSE_CALL.test(name))) frame.chain.skip = true;
        }
      } else {
        const type = NOT_A_VALUE.has(prev) || (prev === ":" && frame.open === "(" && !frame.choice);
        frame.chain = { name, last: name, closes: 0, skip: type || (!top && frames.length === 1),
          key: frame.open === "{" && (prev === "{" || prev === ","), field: frame.field,
          into: frame.call === "merge" ? frame.owner : null, closesThen: frame.owner?.closes ?? 0 };
        chains.push(frame.chain);
      }
      prev = name;
      continue;
    }
    if (c === "<" && frame.chain) { // z.custom<Open>(...): the type is passed over, at most 200 characters
      const type = /<[^()]{0,200}>(?=\()/y;
      type.lastIndex = i;
      if (type.test(text)) { i = type.lastIndex - 1; continue; }
    }
    if ("([{".includes(c)) {
      const owner = c === "(" && /[\w$]$/.test(prev) ? frame.chain : null;
      const call = owner?.last ?? "";
      if (owner && /^(?:strict|strip)$/.test(call)) owner.closes += 1;
      frames.push({ open: c, call, owner, tests: frame.tests || ONLY_TESTS.has(call), chain: null, choice: false, field: frame.field || (c === "{" && /^(?:[(,[:=?&|{]|return)$/.test(prev)) });
    } else if (")]}".includes(c)) {
      if (frames.length > 1) frames.pop();
    } else if (c === ":" && frame.chain?.key && prev === frame.chain.name) {
      frame.chain.skip = true;
      frame.chain = null;
    } else if (c === "?" && !/^\?\s*[.:]/.test(text.slice(i, i + 20))) frame.choice = true;
    else if (c === ";" && frames.length === 1) break; // the next statement on the line
    if (!"([{.?!<>".includes(c) && !")]}".includes(c)) frame.chain = null;
    // "..." comes before a new name; "?." is a "."
    prev = c === "." && (prev === "." || prev === "...") ? "..." : c;
  }
  for (const chain of chains) { // closedAfter: what it is merged into is closed after the merge
    const { into } = chain;
    chain.closedAfter = into ? into.closedAfter || into.closes > chain.closesThen : closed && chain === chains[0];
  }
  return chains.filter((c) => !c.skip).map((c) => ({ name: c.name, closed: c.closes > 0 || c.closedAfter, field: c.field }));
}
/* A Python class line's base classes, by their last name (schemas.Open is Open), or null for any other line. pydantic
 * copies a base's config to the subclass, so a base that keeps unknown keys makes the subclass keep them, unless its
 * own config closes it (P5 T29-C347 low 1). */
const PY_CLOSED = /\bextra\s*=\s*(?:["'](?:forbid|ignore)["']|Extra\.(?:forbid|ignore)\b)|["']extra["']\s*:\s*["'](?:forbid|ignore)["']/;
function pyBases(lines, k) {
  const end = PY_CLASS.test(lines[k]) ? k : PY_CLASS_OPEN.test(lines[k]) ? pyHeaderEnd(lines, k) : -1;
  if (end < 0) return null;
  const header = lines.slice(k, end + 1).join(" ");
  const inside = /\((.*)\)\s*:\s*$/s.exec(header)?.[1] ?? "";
  return inside.split(",").map((b) => /^\s*(?:[A-Za-z_]\w*\.)*([A-Za-z_]\w*)\s*(?:\[|$)/.exec(b)?.[1]).filter(Boolean);
}
/* Where the value that starts at `from` ends: at a `;` or `,` outside its brackets, at a bracket it did not open, or at
 * the end of a line that the next one does not go on with. With `marks`, the `?`, `:`, `||`, `??`, `&&` and `=>` met
 * outside every bracket are added to it as {op, at}. */
function valueEnd(text, from, marks = null) {
  let depth = 0;
  let prev = "";
  let noEnd = -1;
  for (let i = from; i < text.length; i += 1) {
    const c = text[i];
    if (c === "\n") {
      const star = /\n[ \t]*\*[^\n]*/y; // a line inside a block comment
      star.lastIndex = i;
      if (star.test(text)) { i = star.lastIndex - 1; continue; }
      if (depth === 0 && /^(?:[\w$)\]}]|literal)$/.test(prev) && !/^\s*(?:[.?:&*]|\|\||$)/.test(text.slice(i, i + 200))) return i;
    }
    if (/\s/.test(c)) continue;
    if (c === "'" || c === '"' || c === "`" || (c === "/" && /^[(,=:[!&|?{};>]?$/.test(prev))) {
      const end = i > noEnd ? literalEnd(text, i) : -1;
      if (end >= 0) { i = end; prev = "literal"; continue; }
      if (i > noEnd) noEnd = c === "`" ? text.length : (text.indexOf("\n", i) + 1 || text.length + 1) - 1;
    }
    if ("([{".includes(c)) depth += 1;
    else if (")]}".includes(c)) { if (depth === 0) return i; depth -= 1; }
    else if (depth === 0) {
      if (c === ";" || c === ",") return i;
      const two = text.slice(i, i + 2);
      if (two === "||" || two === "??" || two === "&&" || two === "=>") { marks?.push({ op: two, at: i }); prev = c; i += 1; continue; }
      if (c === "?" && !/^\?\.(?!\d)/.test(text.slice(i, i + 3))) marks?.push({ op: "?", at: i });
      else if (c === ":") marks?.push({ op: ":", at: i });
    }
    prev = c;
  }
  return text.length;
}
/* The values `text` may give, as {text, closed}: both sides of `a ? b : c` (not its test), of `||` and of `??`, the
 * last part of `&&`, and what brackets hold, closed when a call after them closes it. {loose: true} is one that a call
 * after the brackets opens. A function gives none. A choice nested 20 deep is not read, so it counts as loose. */
function choices(text, closed, depth = 0) {
  if (depth >= 20) return [{ loose: true }];
  const marks = [];
  const value = text.slice(0, valueEnd(text, 0, marks));
  const each = (parts) => parts.flatMap((part) => choices(part, closed, depth + 1));
  const first = marks.findIndex((m) => m.op === "?");
  const arrow = marks.findIndex((m) => m.op === "=>");
  if (arrow >= 0 && (first < 0 || arrow < first)) return [];
  if (first >= 0) {
    const start = marks[first].at + 1;
    let open = 0;
    for (const { op, at } of marks.slice(first + 1)) {
      if (op === "?") open += 1;
      else if (op === ":" && open > 0) open -= 1;
      else if (op === ":") return each([value.slice(start, at), value.slice(at + 1)]);
    }
    return each([value.slice(start)]);
  }
  const either = marks.filter((m) => m.op === "||" || m.op === "??").map((m) => m.at);
  if (either.length) return each([...either, value.length].map((at, i) => value.slice(i ? either[i - 1] + 2 : 0, at)));
  const both = marks.filter((m) => m.op === "&&").at(-1);
  if (both) return each([value.slice(both.at + 2)]);
  const lead = /^\s*\(/.exec(value);
  if (!lead) return [{ text: value, closed }];
  let close = lead[0].length; // past any comma: (0, x) gives x, and every part is read
  const parts = [];
  for (;;) {
    const end = valueEnd(value, close);
    parts.push(value.slice(close, end));
    close = end + 1;
    if (value[end] !== ",") break;
  }
  const rest = value.slice(close);
  if (PARSED.test(byBrackets(rest).outside)) return [];
  const closes = closed || closesLast(rest);
  if (STAYS_OPEN.test(rest) || (!closes && KEEPS.test(rest))) return [{ loose: true }];
  return parts.flatMap((part) => choices(part, closes, depth + 1));
}
/* What a value that starts with a name rests on, as declares gives it. */
const NAME_FIRST = /^\s*([A-Za-z_$][\w$]*)\s*(?:\.|\?\.|!|$|(?:as|satisfies)\b)/;
const CALL_FIRST = /^\s*(?:(?:await|new)\s+)?[A-Za-z_$][\w$]*\s*(?:<[^()]*>\s*)?\(/;
function valueBases(text, closed, later = false, field = false) {
  // An object literal: call options kept in a name ({ allowUnknown: true }), or schemas by key.
  if (/^\s*\{/.test(text)) return KEEPS.test(text) ? { loose: true } : { bases: passedIn(text, false) };
  const name = NAME_FIRST.exec(text)?.[1];
  if (!name) {
    // make(z.object({...}).passthrough()), createInsertSchema(t).passthrough(): loose by what the call holds or what
    // comes after it (P5 T29-C377 low 1).
    if (!CALL_FIRST.test(text)) return null;
    const { outside, inside } = byBrackets(text);
    if (PARSED.test(outside)) return null;
    const read = withoutAsync(text);
    if (KEEPS.test(later || read === text ? inside : byBrackets(read).inside) || (!field && takesAny(read))) return { loose: true };
    const closes = closed || closesLast(text);
    if (closes ? STAYS_OPEN.test(outside) : KEEPS.test(outside)) return { loose: true };
    return { bases: passedIn(read, closed) };
  }
  const { outside, inside } = byBrackets(text);
  if (PARSED.test(outside)) return null;
  if (!field && takesAny(text)) return { loose: true };
  const passed = passedIn(text, closed);
  // Closed again by its last call (P5 T29-C347 low 2): of what the value starts from, only what a closing call leaves
  // open still counts, and a loose schema nested in it.
  if (closed || closesLast(text)) {
    return STAYS_OPEN.test(text) || KEEPS.test(inside) ? { loose: true } : { bases: [{ name, closed: true }, ...passed] };
  }
  if (KEEPS.test(text)) return { loose: true };
  return { bases: [{ name, closed: false }, ...passed] };
}
/* The declarations of a file: its comment-free lines, each name's places as {k, col, first} (line, column, whether it
 * is the first on its line), and each line's later ones (P5 T29-C368 low 2). `scanned` counts the characters read for
 * declarations and their values; past MAX_SCANNED no more are read, and every name counts as loose. */
const LATER = /(?:^|[^\w$.])(?:const|let|var)\s+([A-Za-z_$][\w$]*)/g;
const MAX_SCANNED = 20_000_000;
const DECLARED = new WeakMap(); // a file's lines -> what declaredIn gives
function declaredIn(raws) {
  if (DECLARED.has(raws)) return DECLARED.get(raws);
  const file = { lines: raws.map(code), texts: new Map(), values: new Map(), at: new Map(), later: new Map(), scanned: 0 };
  const add = (name, place) => {
    if (!file.at.has(name)) file.at.set(name, []);
    file.at.get(name).push(place);
    if (place.first) return;
    if (!file.later.has(place.k)) file.later.set(place.k, []);
    file.later.get(place.k).push({ name, ...place });
  };
  file.lines.forEach((line, k) => {
    const name = declaredName(line);
    // A line that ends the statement before it may declare too: `); const In = ...` (P5 T29-C377 low 1).
    if (name === null && !/^\s*[)\]}:?.|&]/.test(line)) return;
    const start = name === null ? -1 : line.search(word(name));
    if (name !== null) add(name, { k, col: start, first: true });
    for (const m of line.matchAll(LATER)) {
      let col = m.index + m[0].length - m[1].length;
      if (col !== start) add(m[1], { k, col, first: false });
      for (;;) { // const a = 1, b = 2
        const next = /,\s*([A-Za-z_$][\w$]*)\s*(?::[^=,;]*)?=(?![=>])/y;
        next.lastIndex = scan(file, line, col + 1);
        const more = next.exec(line);
        if (!more) break;
        col = more.index + more[0].indexOf(more[1]);
        add(more[1], { k, col, first: false });
      }
    }
  });
  DECLARED.set(raws, file);
  return file;
}
function textOf(file, k) {
  const { lines, texts } = file;
  if (!texts.has(k)) {
    if (file.scanned > MAX_SCANNED) return "";
    texts.set(k, declarationText(lines, k));
    file.scanned += texts.get(k).length;
  }
  return texts.get(k);
}
function scan(file, text, from) {
  const end = file.scanned > MAX_SCANNED ? from : valueEnd(text, from);
  file.scanned += end - from + 1;
  return end;
}
/* The text of the value declared at line `k`, column `col`, or null when there is none. It may start on a line after
 * the `=`. */
function valueAt(file, k, col) {
  const place = `${k}:${col}`;
  if (!file.values.has(place)) file.values.set(place, readValue(file, k, col));
  return file.values.get(place);
}
function readValue(file, k, col) {
  const { lines } = file;
  const eq = lines[k].indexOf("=", col);
  if (eq < 0 || /[=>]/.test(lines[k][eq + 1] ?? "")) return null;
  let text = textOf(file, k);
  let from = eq + 1;
  if (lines[k].slice(from, from + 200).trim() === "" && lines[k].slice(from).trim() === "") {
    let next = k + 1;
    while (next < lines.length && next < k + 50 && noCode(lines[next])) next += 1;
    if (next >= lines.length) return null;
    text = textOf(file, next);
    from = 0;
  }
  return text.slice(from, scan(file, text, from));
}
/* One declaration of `file` (declaredIn), at a place of it: {loose: true}, null when it is not a schema, or {bases},
 * the names it starts from (a value's first name, the names passedIn finds, a Python class's bases) as {name, closed},
 * whose own declarations then decide. closed: a closing call follows, here or on the value that led here, so only what
 * STAYS_OPEN or sits nested still counts. */
function declares(file, { k, col, first }, closed = false, field = false) {
  const { lines } = file;
  if (first) {
    // With another declaration later on the line, only its own value is read.
    const own = file.later.has(k) && !/class\s+$/.test(lines[k].slice(Math.max(0, col - 20), col)) ? valueAt(file, k, col) : null;
    const built = builds(lines[k]) ? own ?? textOf(file, k) : null;
    const parents = pyBases(lines, k);
    if (built !== null && KEEPS.test(built) && (!closed || parents)) return { loose: true };
    if (parents) return PY_CLOSED.test(built ?? "") ? null : { bases: parents.map((base) => ({ name: base, closed })) };
  }
  if (/(?:^|[^\w$.])type\s+$/.test(lines[k].slice(Math.max(0, col - 20), col))) return null;
  const value = valueAt(file, k, col);
  if (value === null) return null;
  const found = choices(value, closed).map((part) => (part.loose ? part : valueBases(part.text, part.closed, !first, field))).filter(Boolean);
  if (found.some((f) => f.loose)) return { loose: true };
  return found.length ? { bases: found.flatMap((f) => f.bases) } : null;
}
/* yup and Joi in the words the checks here read (T29 A1F9), for a file that uses them; other lines come back as given.
 * yup.object(...) keeps unknown keys, so it is looseObject unless its own chain closes it. .noUnknown() does, unless
 * its argument is anything but true or a message; .exact() does only where nothing is cast, since it is a test and
 * cast() runs none. .stripUnknown() does too, unless something strict, which in yup only stops casting, or a
 * stripUnknown that is not true may reach the handler (strictIn). A handler (lines `lo` to `hi`) whose every yup or Joi
 * call has stripUnknown: true needs no closed yup schema. In Joi, stripUnknown wins over allowUnknown beside it, a
 * .pattern(key, value) keeps the keys it matches, and Joi.object() with no keys takes any, but in a field of another
 * object both say nothing of that object's own keys. In a file that uses zod too, .strict() on a name keeps zod's
 * meaning. */
const YUP_FROM = /\bimport\s+([\w$\s{},*]{1,500}?)\s*from\s*["']yup["']|\b(?:const|let|var)\s+([\w$\s{},:]{1,500}?)\s*=\s*(?:await\s+import|require)\s*\(\s*["']yup["']/g;
const JOI_FROM = /\bimport\s+(?:\*\s*as\s+)?([A-Za-z_$][\w$]*)\s*(?:,[^;"']{0,500})?from\s*["'](?:@hapi\/)?joi["']|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+import|require)\s*\(\s*["'](?:@hapi\/)?joi["']/g;
const VALIDATES = /\.\s*(?:validate(?:Sync|Async)?|cast)\s*\(/g;
// A file's lines -> {text, lines, joi, sets, kept}, or null when it uses neither. sets: options.allowUnknown = true.
const PLAIN = new WeakMap();
/* Whether options hold stripUnknown: true, with nothing after it that could change it (a spread, a second one). */
function stripsAll(given) {
  const last = given.lastIndexOf("stripUnknown");
  return last >= 0 && /^stripUnknown["']?\s*:\s*true\s*(?:[,}]|$)/.test(given.slice(last, last + 200)) && !given.includes("...", last);
}
/* Reads values in `text` until 4 million characters are read, then gives "" for each, which closes nothing. */
function reader(text) {
  let read = 0;
  return (from) => {
    if (read > 4_000_000) return "";
    const value = text.slice(from, valueEnd(text, from));
    read += value.length + 1;
    return value;
  };
}
/* The arguments of the call whose bracket ends before `from`, and where they end. */
function argsAt(text, value, from) {
  const args = [];
  let end = from;
  for (;;) {
    const given = value(end);
    args.push(given);
    end += given.length;
    if (text[end] !== "," || args.length >= 10) return { args, end };
    end += 1;
  }
}
function stripsInCalls(handler) {
  const value = reader(handler);
  const calls = [...handler.matchAll(VALIDATES)].map((m) => argsAt(handler, value, m.index + m[0].length).args[1] ?? ""); // the options come second
  return calls.length > 0 && calls.every((given) => stripsAll(given));
}
/* The names this file declares that it also names where their value may change: Object.assign(o, ...), o[key] = ...,
 * f(o), const p = o, a loop or a destructuring that sets o.allowUnknown. Every mention counts but the ones known to
 * leave the value as it is: its declaration, a copy (...o), a setting of it that keeps no keys (o.abortEarly), a key,
 * a type, an export, and a yup or Joi schema's call that takes it as an argument (schemaCalls). A name of another scope
 * counts too. */
const TAKES_OPTIONS = /\.\s*(?:validate(?:Sync|Async)?|cast|attempt|prefs|preferences|options)\s*\(/g;
const READS_SETTING = /\s*(?:[!?]\s*)?\.\s*(?!(?:allowUnknown|stripUnknown|strict|__proto__)\b)[\w$]+(?![\w$])(?!\s*(?:(?:[!?]\s*)?\.|[[(]))/y;
// `text` with its lists of exports blanked: export { a, b }, module.exports = { a, b }, export default a.
const withoutExports = (text) => text.replace(/\b(?:export|module\s*\.\s*exports\s*=)\s*\{[\w$\s,]*\}|\bexport\s+default\s+[\w$]+[ \t]*(?:;|$)/gm, (list) => list.replace(/[^\n]/g, " "));
/* The start of a chain of calls that ends before `end`, as {name, called, start}: Input.concat(x) starts at Input, and
 * object({...}).required() at object, which is called. null for any other shape, and when a call in it may give back
 * something that is no schema. `budget.left` is how many more characters may be read. */
const GIVES_VALUE = /^(?:validate|cast|attempt|assert|describe|meta|getDefault|isValid)/;
function chainFrom(plain, other, end, budget) {
  let i = end;
  const back = (re) => { while (i > 0 && re.test(plain[i - 1])) { i -= 1; budget.left -= 1; } };
  while (budget.left > 0) {
    back(/[\s!?]/);
    const called = plain[i - 1] === ")";
    if (called) {
      if (other[i - 1] < 0) return null;
      i = other[i - 1];
      back(/\s/);
      if (plain[i - 1] === ">") i -= /<[^<>()=;]{0,200}>$/.exec(plain.slice(Math.max(0, i - 202), i))?.[0].length ?? 0;
      back(/\s/);
    }
    const last = i;
    back(/[\w$]/);
    const name = plain.slice(i, last);
    const start = i;
    budget.left -= 1;
    if (name === "") return null;
    back(/\s/);
    if (plain[i - 1] !== "." || plain.slice(Math.max(0, i - 3), i) === "...") return { name, called, start };
    if (!called || GIVES_VALUE.test(name)) return null;
    i -= 1;
  }
  return null;
}
/* Whether the call whose dot is at a place in `text` is one on a yup or Joi schema, or on yup or Joi itself: its chain
 * starts at their import, or at a name every declaration of which is such a chain. A schema this file does not show, one
 * in an object or made by a function, and a name that is also a parameter, taken out of something, set in a way that
 * declares does not read, or given methods, are not known, so they are not. `declared` holds the places of the
 * declarations. Named limits: a method put on a schema in a function it is passed to or by a key that is worked out,
 * and a wrapper this project imports as Joi, joi, yup or Yup, which is read as the package (an extended Joi is one). */
const PACKAGE = String.raw`["'](?:(?:@hapi\/)?joi|yup)["']`;
const REQUIRED = new RegExp(String.raw`^\s*(?:await\s+import|require)\s*\(\s*${PACKAGE}\s*\)\s*$`);
const TAKEN_OUT = new RegExp(String.raw`^\s*=\s*(?:await\s+import|require)\s*\(\s*(?:${PACKAGE}|["']celebrate["'])`);
const SET_AGAIN = /(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:(?:\|\||&&|\?\?)?=(?!=)|(?:of|in)\b)|\b(?:assign|set|defineProperty|defineProperties|setPrototypeOf)\s*\(\s*([A-Za-z_$][\w$]*)/g;
const SETS_METHOD = /(?<!\bthis)\.\s*(?:validate(?:Sync|Async)?|cast|attempt|prefs|preferences|options|__proto__)\s*(?:\|\||&&|\?\?)?=(?![=>])/;
function schemaCalls(file, text, other, declared) {
  if (SETS_METHOD.test(text)) return () => false;
  const source = file.lines.join("\n");
  const budget = { left: 4_000_000 };
  const roots = new Set(["Joi", "joi", "yup", "Yup"]);
  for (const m of source.matchAll(JOI_FROM)) roots.add(m[1] ?? m[2]);
  for (const m of source.matchAll(YUP_FROM)) for (const name of (m[1] ?? m[2]).replace(/[\w$]+\s*(?:\sas\s|:)/g, "").match(/[\w$]+/g) ?? []) roots.add(name);
  const unsure = new Set(); // names that are something else in a part of the file
  for (const m of text.matchAll(SET_AGAIN)) if (m[2] || !declared.has(m.index)) unsure.add(m[1] ?? m[2]);
  // The names in a list of parameters, or in what a destructuring takes out.
  for (const m of text.matchAll(/\)(?=\s*(?:=>|\{|:))|[\]}](?=\s*(?:=(?![=>])|:|(?:of|in)\b))/g)) {
    const open = other[m.index] < 0 ? Math.max(0, m.index - 200) : other[m.index]; // -1 in a template string
    if (/(?<![\w$.])(?:if|while|switch|for)\s*$/.test(text.slice(Math.max(0, open - 20), open)) || TAKEN_OUT.test(source.slice(m.index + 1, m.index + 200))) continue;
    budget.left -= m.index - open;
    if (budget.left < 0) return () => false;
    for (const own of text.slice(open + 1, m.index).matchAll(/(?<![\w$]|(?<!\.\.)\.)([A-Za-z_$][\w$]*)(?![\w$]|\s*(?:[.(!]|\?\s*\.))/g)) unsure.add(own[1]);
  }
  const schemas = new Map(); // a name -> whether each of its declarations is a schema
  const isSchema = (chain, depth) => {
    if (chain === null || unsure.has(chain.name)) return false;
    const { name, called } = chain;
    if (!file.at.has(name)) return roots.has(name);
    if (called || depth >= 20) return false;
    if (!schemas.has(name)) {
      schemas.set(name, false); // for one that leads back to itself
      const places = file.at.get(name).filter(({ k, col }) => !/(?:^|[^\w$.])(?:type|interface)\s+$/.test(file.lines[k].slice(Math.max(0, col - 20), col)));
      schemas.set(name, places.length > 0 && places.every(({ k, col }) => {
        const own = valueAt(file, k, col);
        if (own === null || file.scanned > MAX_SCANNED) return false;
        if (REQUIRED.test(own)) return true;
        const value = paired(own);
        const typed = /(?:(?<!\s)\s+(?:as|satisfies)\s+[\w$.]+(?:<[^()=;]{0,200}>)?){1,3}$/.exec(value.plain.trimEnd());
        const from = chainFrom(value.plain, value.other, typed?.index ?? own.length, budget);
        return from !== null && value.plain.slice(0, from.start).trim() === "" && isSchema(from, depth + 1);
      }));
    }
    return schemas.get(name);
  };
  return (dot) => isSchema(chainFrom(text, other, dot, budget), 0);
}
function changedNames(file) {
  if (file.changed) return file.changed;
  const changed = new Set();
  const { plain, other } = paired(file.lines.join("\n"), true);
  const text = withoutExports(plain);
  const known = new Set();
  const starts = [0];
  for (const line of file.lines) starts.push(starts.at(-1) + line.length + 1);
  for (const places of file.at.values()) for (const { k, col } of places) known.add(starts[k] + col);
  const value = reader(text);
  const declared = new Set(known);
  let onSchema = null;
  for (const m of text.matchAll(TAKES_OPTIONS)) {
    let at = m.index + m[0].length;
    for (const given of argsAt(text, value, at).args) {
      const lead = /^\s*(?=[A-Za-z_$][\w$]*\s*(?:(?:as|satisfies)\s+[\w$.]+\s*)?$)/.exec(given);
      if (lead) {
        onSchema ??= schemaCalls(file, text, other, declared);
        if (!onSchema(m.index)) break;
        known.add(at + lead[0].length);
      }
      at += given.length + 1;
    }
  }
  let end = 0;
  let last = ""; // the word before, when only space is between
  for (const m of text.matchAll(/[\w$]+/g)) {
    const gap = text.slice(end, m.index).trimEnd();
    const word = gap === "" ? last : "";
    end = m.index + m[0].length;
    last = m[0];
    if (!file.at.has(m[0]) || changed.has(m[0]) || known.has(m.index) || gap.endsWith(".") || word === "typeof") continue;
    READS_SETTING.lastIndex = end;
    if (READS_SETTING.test(text)) continue;
    if (/[{,(]$/.test(gap) && /^\s*:/.test(text.slice(end, end + 50))) continue; // a key, or a parameter with a type
    changed.add(m[0]);
  }
  file.changed = changed;
  return changed;
}
/* Whether a yup or Joi call in `text` takes options that this file does not show: a name it does not declare, or
 * declares as anything but an object literal, or may change later (changedNames), or a value made by a call. A
 * validate() that is not called by its name (.call, .bind, kept in a name) is not followed, so its options count too.
 * In a Joi file, `all` of it is read for the options put in a schema. */
function optionsUnread(lines, text, all = null) {
  if (/\.\s*validate(?:Sync|Async)?\b(?!\s*\()|(?<![\w$])(?:validate(?:Sync|Async)?|cast|attempt)\s*\.\s*(?:call|apply|bind)\b/.test(text)) return true;
  let file = null;
  const unread = (given, depth) => {
    const option = given.trim().replace(/\s+(?:as|satisfies)\s+[\w$.]+$/, "");
    if (option === "" || option === "undefined" || option === "null" || /^(["'`])(?:(?!\1)[^\\])*\1$/.test(option)) return false;
    const name = /^[A-Za-z_$][\w$]*$/.test(option);
    if (!name && !option.startsWith("{")) return true;
    if (!name && all !== null && stripsAll(option)) return false; // in Joi it wins; in yup something strict still undoes it
    if (!name && /\]\s*:/.test(option)) return true; // a key named by a value
    if (!name) return [...option.matchAll(/\.\.\.\s*([^,}]*)/g)].some((m) => depth >= 5 || unread(m[1], depth + 1));
    file ??= declaredIn(lines);
    const places = file.at.get(option);
    return !places || depth >= 5 || changedNames(file).has(option) || places.some(({ k, col }) => {
      const own = valueAt(file, k, col);
      return !/^\s*(?:Object\s*\.\s*freeze\s*\(\s*)?\{/.test(own ?? "") || unread(own.replace(/^\s*Object\s*\.\s*freeze\s*\(([^]*)\)\s*$/, "$1"), depth + 1);
    });
  };
  const calls = (from, re) => {
    const value = reader(from);
    return [...from.matchAll(re)].map((m) => ({ call: m[0], args: argsAt(from, value, m.index + m[0].length).args }));
  };
  return calls(text, /\.\s*(?:validate(?:Sync|Async)?|cast|attempt)\s*\(/g).some(({ call, args }) => args.slice(call.includes("attempt") ? 2 : 1).some((own) => unread(own, 0)))
    // Joi's take one argument; a router's options("/path", ...) takes more.
    || (all !== null && calls(all, /\.\s*(?:prefs|preferences|options)\s*\(/g).some(({ args }) => args.length === 1 && unread(args[0], 0)));
}
/* Whether something strict, or a stripUnknown that is not true, may reach the yup schemas a handler parses. One in
 * another call's options (an AI client's strict: true) does not: it stands in a top declaration of the file that
 * nothing leads to, not a name in the handler, not a statement at the top of the file that is no declaration, and not
 * a declaration whose value is worked out from one of those names (const done = setup()). Anything else counts, and so
 * does any use of a schema's spec, where yup keeps the setting. */
const SETS_STRICT = /\.\s*strict\s*\((?!\s*false\b)|\b(?:strict|stripUnknown)\s*=(?![=>])|[{,]\s*(?:strict|stripUnknown)\s*[,}]|\.\s*clone\s*\(\s*[^)\s]|\.\s*spec\b|[{,]\s*spec\s*[,}:]|\[\s*["'`]spec["'`]/;
const TOP_DECLARES = /^(?:export\s+)?(?:default\s+)?(?:declare\s+|abstract\s+|async\s+)*(?:const|let|var|class|interface|type|function)\b/;
// A declaration that runs nothing where it stands, by its text outside brackets: a type, a function, an arrow function.
const RUNS_LATER = /^(?:export\s+)?(?:default\s+)?(?:declare\s+)?(?:(?:type|interface)\s|(?:async\s+)?function\b|(?:const|let|var)\s+[\w$]+\s*(?::[^={};]*)?=\s*(?:async\b\s*)?(?:function\b|(?:\(\)|[\w$]+)[^={};()]*=>))[^{};]*(?:\{\})?\s*;?\s*$/;
const STRICT_OPTION = /\bstrict\b["']?\s*:(?!\s*false\b)|\bstripUnknown\b["']?\s*:(?!\s*true\b)/;
function strictIn(text, lines, lo, hi) {
  if (SETS_STRICT.test(text)) return true;
  const hits = lines.flatMap((line, k) => (STRICT_OPTION.test(line) ? [k] : []));
  if (hits.length === 0) return false;
  if (hits.some((k) => k >= lo - 1 && k < hi)) return true;
  const file = declaredIn(lines);
  const names = (words) => new Set((words.match(/[A-Za-z_$][\w$]*/g) ?? []).filter((name) => file.at.has(name)));
  const namedBy = new Map(); // a name -> the top declarations that name it, as {name, runs}
  const apart = new Map(); // a line -> the top declaration it is part of
  for (const [name, places] of file.at) {
    for (const { k, first } of places) {
      if (!first || !TOP_DECLARES.test(lines[k]) || file.later.has(k)) continue;
      const own = textOf(file, k);
      if (file.scanned > MAX_SCANNED) return true;
      if (own.split("\n").length > 200) continue; // cut short
      const outside = byBrackets(paired(own).plain).outside;
      const runs = !RUNS_LATER.test(outside);
      if (/;\s*\S/.test(outside) || (runs && /^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b/.test(outside))) continue; // another statement after it
      const top = { name, runs };
      for (let j = k; j < k + own.split("\n").length - 1; j += 1) apart.set(j, top);
      for (const other of names(own)) {
        if (!namedBy.has(other)) namedBy.set(other, []);
        namedBy.get(other).push(top);
      }
    }
  }
  const reached = new Set();
  const leads = new Set(); // reached, or a function that names one of these
  const todo = []; // the reached names whose declarations are not read yet
  const reach = (name) => {
    if (reached.has(name)) return;
    reached.add(name);
    leads.add(name);
    todo.push(name);
  };
  const add = (words) => names(words).forEach(reach);
  withoutExports(lines.join("\n")).split("\n").forEach((line, k) => { if ((k >= lo - 1 && k < hi) || !apart.has(k)) add(line); });
  for (const name of leads) { // the loop also reads what is added in it
    for (const top of namedBy.get(name) ?? []) {
      leads.add(top.name);
      if (top.runs) reach(top.name);
    }
    while (todo.length) {
      for (const { k } of file.at.get(todo.pop())) {
        const own = textOf(file, k);
        if (file.scanned > MAX_SCANNED || STRICT_OPTION.test(own) || own.split("\n").length > 200) return true;
        add(own);
      }
    }
  }
  return hits.some((k) => !apart.has(k) || reached.has(apart.get(k).name));
}
function yupObjects(text) {
  const spaces = new Set(["yup", "Yup"]);
  const objects = new Set();
  for (const m of text.matchAll(YUP_FROM)) {
    const names = m[1] ?? m[2];
    for (const own of [/^\s*(?:type\s+)?([A-Za-z_$][\w$]*)/, /\*\s*as\s+([A-Za-z_$][\w$]*)/]) if (own.test(names)) spaces.add(own.exec(names)[1]);
    const object = /[{,]\s*object\s*(?:(?:as\s|:)\s*([A-Za-z_$][\w$]*)\s*)?[,}]/.exec(names);
    if (object) objects.add(object[1] ?? "object");
  }
  const any = [`(?:${[...spaces].map(escapeRe).join("|")})\\s*\\.\\s*object`, ...[...objects].map(escapeRe)].join("|");
  return new RegExp(`(?<![\\w$.])(?:${any})\\s*(?:<[^()=;]{0,500}>\\s*)?\\(`, "g");
}
function yupKept(text, strict, castKeeps) {
  const casts = /\.\s*cast\s*\(/.test(text);
  let out = text.replace(/\.(\s*)noUnknown(\s*\(\s*(?:\)|true\s*[,)]|["'`]))/g, casts && castKeeps ? ".$1loose$2" : ".$1strip$2")
    .replace(/\.(\s*)noUnknown(\s*\()/g, ".$1loose$2").replace(/\.(\s*)exact(\s*\()/g, casts ? ".$1exactTest$2" : ".$1strip$2")
    .replace(/\.(\s*)stripUnknown(\s*\()/g, strict ? ".$1loose$2" : ".$1strip$2");
  if (!/\bzod\b/.test(out)) out = out.replace(/\.(\s*)strict(\s*\()/g, ".$1strictTypes$2");
  const value = reader(out);
  return out.replace(yupObjects(out), (made, at) => {
    const own = value(at + made.length - 1).replace(/\.(\s*)strict(?=\s*\()/g, ".$1strictTypes");
    return `yup.${closesLast(own) ? "object" : "looseObject"}(${made.replace(/[^\n]/g, "")}`; // the lines stay where they are
  });
}
/* Joi's empty objects, patterns and keys() with nothing in it, which takes the keys off a schema, marked .unknown(true), but for those in a field of another object. */
function joiKept(text) {
  const names = new Set(["Joi", "joi"]);
  for (const m of text.matchAll(JOI_FROM)) names.add(m[1] ?? m[2]);
  // Its other names: const J = Joi.extend(...), Joi.defaults(...), Joi.
  for (const m of text.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]{0,200})?=\s*([A-Za-z_$][\w$]*)\s*(?:\.\s*(?:extend|defaults)\s*\(|[;,\n]|$)/g)) if (names.has(m[2])) names.add(m[1]);
  const none = String.raw`null\b|undefined\b`;
  const open = new RegExp(String.raw`(?<![\w$.])(?:${[...names].map(escapeRe).join("|")})\s*\.\s*object\s*(?:<[^()=;]{0,500}>\s*)?\(\s*(?:${none})?\s*\)`
    + String.raw`(?!\s*\.\s*(?:keys\s*\((?!\s*(?:\)|${none}))|append\s*\((?!\s*(?:\)|${none}|\{\s*\}))))|\.\s*pattern\s*\(|\.\s*keys\s*\(\s*(?:${none})?\s*\)`, "g");
  if (text.search(open) < 0) return text;
  const { plain, other } = paired(text);
  const value = reader(text);
  let named = null; // what this file sets to anything but a new Map or the like, whose keys() is another
  const isSchema = (before) => {
    if (/\)\s*$/.test(before)) return true;
    named ??= new Set([...text.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]{0,200})?=(?!\s*new\b)/g)].map((m) => m[1]));
    return named.has(/(?<![\w$.])[A-Za-z_$][\w$]*$/.exec(before.trimEnd())?.[0]);
  };
  let at = 0;
  let end = -1; // where the object whose fields are now read ends
  return text.replace(open, (made, index) => {
    for (; at < index; at += 1) {
      if (at > end && plain[at] === "{" && other[at] >= 0 && /\.\s*(?:object|keys|append)\s*(?:<[^()=;]{0,100}>\s*)?\(\s*$/.test(plain.slice(Math.max(0, at - 150), at))) end = other[at];
    }
    if (index < end) return made;
    if (/^\.\s*keys/.test(made)) return isSchema(text.slice(Math.max(0, index - 200), index)) ? `${made}.unknown(true)` : made;
    if (!made.endsWith("(")) return `${made}.unknown(true)`;
    // A string's pattern takes a regex, and at most a name or { name, invert }.
    const [, second = ""] = argsAt(text, value, index + made.length).args;
    return second.trim() === "" || /^\s*(?:["'`]|\{\s*(?:name|invert)\b)/.test(second) ? made : `.unknown(true)${made}`;
  });
}
/* o.validate?.(...) and o["validate"](...) as o.validate(...), and o["__proto__"] as o.__proto__, the lines kept in place. */
const CALLED = "(?:validate(?:Sync|Async)?|cast|attempt|prefs|preferences|options|__proto__)";
const QUOTED_CALL = new RegExp(`(?:\\?\\s*\\.\\s*)?\\[\\s*(["'\`])(${CALLED})\\1\\s*\\]`, "g");
const MAYBE_CALL = new RegExp(`(\\.\\s*${CALLED})(\\s*)\\?\\s*\\.\\s*(?=\\()`, "g");
const plainCalls = (text) => text.replace(QUOTED_CALL, (made, _, name) => `.${name}${made.replace(/[^\n]/g, "")}`)
  .replace(MAYBE_CALL, (made, name) => `${name}${made.slice(name.length).replace(/[^\n]/g, "")}`);
function plainWords(raws, lo, hi) {
  if (!PLAIN.has(raws)) {
    const uses = raws.some((line) => /\byup\b|\bjoi\b/i.test(line));
    const text = !uses ? "" : joiKept(plainCalls(raws.map(code).join("\n"))
      .replace(/\{[^{}]*\}/g, (given) => (stripsAll(given) ? given.replace(/\ballowUnknown\b/g, "allowsUnknown") : given)));
    PLAIN.set(raws, uses ? { text, lines: text.split("\n"), joi: /\bjoi\b/i.test(text),
      sets: /\.\s*allowUnknown\s*=(?!=|\s*false\b)/.test(text), kept: new Map() } : null);
  }
  const file = PLAIN.get(raws);
  if (file === null) return raws;
  const { text, lines } = file;
  const handler = lines.slice(lo - 1, hi).join("\n");
  const unread = optionsUnread(lines, handler);
  const strict = unread || strictIn(text, lines, lo, hi);
  if (!strict && stripsInCalls(handler)) return lines;
  const castKeeps = unread || /\bstripUnknown\b["']?\s*(?::(?!\s*true\b)|[,}=])/.test(text);
  const kind = `${strict} ${castKeeps}`;
  if (!file.kept.has(kind)) file.kept.set(kind, yupKept(text, strict, castKeeps).split("\n"));
  return file.kept.get(kind);
}
/* Whether a handler (its comment-free lines) of a file that uses Joi takes the value of a validate() whose error it
 * never reads: Joi's validate() throws nothing, awaited or not, and its value keeps the unknown keys it refused
 * (T29 A1F9). The error must be read off the call itself, off the name the result is set to, or by the name it is
 * taken out under, after the call and before that name is set again. A result that goes anywhere else is not followed,
 * so it counts as unread. stripUnknown: true does not help: a value refused for another field keeps them. A yup schema's
 * validate() throws. */
function joiErrorUnread(lines, body) {
  const text = body.join("\n");
  if (!/\.\s*validate\s*\(/.test(text)) return false;
  const { plain, other } = paired(text);
  let steps = 0;
  const skip = (i) => { let k = i; while (k > 0 && /\s/.test(plain[k - 1])) k -= 1; steps += i - k + 1; return k; };
  // Where the chain that ends at `at` starts: Input, schemas.note, Joi.object({...}).required().
  const chainStart = (at) => {
    let i = at;
    for (;;) {
      i = skip(i);
      while (i > 0 && "!?".includes(plain[i - 1])) i = skip(i - 1);
      while (i > 0 && ")]".includes(plain[i - 1]) && other[i - 1] >= 0) i = skip(other[i - 1]);
      if (plain[i - 1] === ">") i = skip(i - (/<[^<>()=;]{0,200}>$/.exec(plain.slice(Math.max(0, i - 202), i))?.[0].length ?? 0));
      const last = i;
      while (i > 0 && /[\w$]/.test(plain[i - 1])) i -= 1;
      steps += last - i;
      const dot = skip(i);
      if (plain[dot - 1] !== "." || steps > 4_000_000) return i;
      i = dot - 1;
    }
  };
  // The place of the `=` that sets what stands at `at`, over the other side of a choice, or -1.
  const setAt = (at) => {
    let i = skip(at);
    const isSet = (k) => plain[k] === "=" && !/[=!<>+\-*/%&|?^]/.test(plain[k - 1] ?? "") && !/[=>]/.test(plain[k + 1]);
    if (isSet(i - 1)) return i - 1;
    if (!"?:|&".includes(plain[i - 1] ?? " ")) return -1;
    for (const end = i; i > 0 && steps <= 4_000_000; i -= 1, steps += 1) {
      const c = plain[i - 1];
      if (")]}".includes(c) && other[i - 1] >= 0) i = other[i - 1] + 1;
      else if (";,([{".includes(c)) return -1;
      else if (isSet(i - 1)) return /\b(?:return|case|throw)\b/.test(plain.slice(i, end)) ? -1 : i - 1;
    }
    return -1;
  };
  let calls = 0;
  for (const m of text.matchAll(/\.\s*validate\s*\(/g)) {
    if ((calls += 1) > 200 || steps > 4_000_000) return true; // more than any handler makes: not read, so not taken as checked
    const bracket = m.index + m[0].length - 1;
    let end = other[bracket];
    if (end < 0) return true;
    if (plain.slice(bracket + 1, end).trim() === "" && text.slice(bracket + 1, end).trim() === "") continue; // form.validate(): no schema's
    let start = chainStart(m.index);
    if (isYup(lines, plain.slice(start, m.index))) continue;
    for (;;) { // await, and brackets around the call alone
      const before = skip(start);
      const waits = /(?<![\w$.])await$/.exec(plain.slice(Math.max(0, before - 6), before));
      if (waits) { start = before - 5; continue; }
      if (plain[before - 1] !== "(" || !/^\s*\)/.test(plain.slice(end + 1, end + 200)) || other[before - 1] < 0) break;
      const ahead = skip(before - 1);
      if (/[\w$)\]>]/.test(plain[ahead - 1] ?? "") && !/(?<![\w$.])(?:await|return)$/.test(plain.slice(Math.max(0, ahead - 7), ahead))) break;
      end = other[before - 1];
      start = before - 1;
    }
    const next = /^\s*[!?]?\s*(?:\.\s*([\w$]+)|(?:\.\s*)?\[\s*["'`]([\w$]+)["'`]\s*\])/.exec(text.slice(end + 1, end + 200));
    if (next && (next[1] ?? next[2]) === "error") continue;
    if (next) return true;
    const eq = setAt(start);
    if (eq < 0 || !errorRead(text, plain, other, eq, end + 1)) return true;
    steps += text.length - end; // what errorRead goes over
  }
  return false;
}
/* Whether the error of the result set at `eq` is read in the text from `from` on. */
function errorRead(text, plain, other, eq, from) {
  const left = plain.slice(Math.max(0, eq - 1_000), eq).replace(/([\w$}\])])\s*:[^=;{}()]*$/, "$1").trimEnd();
  const cutAt = (re) => { const at = plain.slice(from).search(re); return at < 0 ? plain.length : from + at; };
  const own = (name) => `(?<![\\w$.])${name.split(/\s*\.\s*/).map(escapeRe).join("\\s*\\.\\s*")}(?![\\w$])`;
  if (left.endsWith("}")) {
    const open = left.lastIndexOf("{", left.length - 1);
    const taken = /[{,]\s*error\s*(?::\s*([A-Za-z_$][\w$]*)\s*)?(?:=[^,{}]*)?[,}]/.exec(left.slice(open));
    if (!taken) return false;
    const name = own(taken[1] ?? "error");
    // Up to where the name is set or taken again, and not in a catch that has an error of that name.
    const cut = cutAt(new RegExp(`\\{[^{}]*${name}[^{}]*\\}\\s*(?::[^=;{}()]{0,200})?=(?![=>])|${name}\\s*=(?![=>])`));
    let rest = plain.slice(from, cut);
    for (const m of [...rest.matchAll(new RegExp(`\\bcatch\\s*\\(\\s*${name}[^(){}]*\\)\\s*\\{`, "g"))].reverse()) {
      const first = from + m.index + m[0].length - 1;
      const last = other[first] < 0 ? cut : Math.min(cut, other[first]);
      rest = rest.slice(0, m.index) + rest.slice(last - from);
    }
    return new RegExp(`${name}(?!\\s*:)`).test(rest);
  }
  const set = /(?<![\w$.])[A-Za-z_$][\w$]*(?:\s*\.\s*[\w$]+)*$/.exec(left)?.[0];
  if (!set) return false;
  const result = own(set);
  const cut = cutAt(new RegExp(`${result}\\s*=(?![=>])`));
  const rest = plain.slice(from, cut);
  // Taken out by name later (const { error } = r): that name must be used too.
  const taken = [...rest.matchAll(new RegExp(`(\\{[^{}]*\\berror\\b[^{}]*\\}\\s*(?::[^=;{}()]{0,200})?)=\\s*${result}(?!\\s*[.([])`, "g"))].slice(0, 20);
  return new RegExp(`${result}\\s*[!?]?\\s*\\.\\s*error\\b`).test(rest)
    || taken.some((m) => errorRead(text, plain, other, from + m.index + m[1].length, from + m.index + m[0].length))
    || new RegExp(`${result}\\s*(?:!|\\?\\s*\\.)?\\s*\\[\\s*["'\`]error["'\`]\\s*\\]`).test(text.slice(from, cut));
}
/* Whether the schema a chain starts from is built by yup, in every declaration of its name. */
function isYup(lines, chain) {
  if (/^\s*yup\s*\./i.test(chain)) return true;
  const file = declaredIn(lines);
  const yup = (name, depth) => {
    const places = file.at.get(name);
    return places !== undefined && depth < 20 && places.every(({ k, col }) => {
      const own = valueAt(file, k, col) ?? "";
      if (/\bjoi\b/i.test(own)) return false;
      return /^\s*yup\s*\./i.test(own) || yup(NAME_FIRST.exec(own)?.[1], depth + 1);
    });
  };
  return yup(/^\s*([A-Za-z_$][\w$]*)\s*[.?!]?/.exec(chain)?.[1], 0);
}
/* Whether `texts` (handler lines) name a schema this file declares loose, or the declaration on line `from` (counted
 * from 0; a schema, or what its parse gives back) is built from one. Only the names used there are read, and the names
 * their values are built from. */
function namesLoose(raws, texts, from = null) {
  if (!raws.some((line) => KEEPS.test(line) || MAY_TAKE_ANY.test(line))) return false;
  const file = declaredIn(raws);
  const { lines, at } = file;
  const seen = [new Set(), new Set(), new Set(), new Set()]; // the names reached: open, through a closing call, and each as a field
  const todo = [];
  const add = ({ name, closed, field = false }) => {
    const reached = seen[Number(closed) + 2 * Number(field)];
    if (!at.has(name) || reached.has(name)) return;
    reached.add(name);
    todo.push({ name, closed, field });
  };
  const looseAt = (place, closed, field = false) => {
    const found = declares(file, place, closed, field);
    (found?.bases ?? []).forEach((base) => add({ ...base, field: field || base.field }));
    return found?.loose === true || file.scanned > MAX_SCANNED;
  };
  if (from !== null) {
    if (pyBases(lines, from)) { if (looseAt({ k: from, col: 0, first: true }, false)) return true; }
    else {
      passedIn(declarationText(lines, from).replace(/^[^=]*=/, ""), false, true).forEach(add);
      for (const { k, col } of file.later.get(from) ?? []) passedIn(valueAt(file, k, col) ?? "", false, true).forEach(add);
    }
  }
  for (const text of texts) for (const name of text.match(/[A-Za-z_$][\w$]*/g) ?? []) add({ name, closed: false });
  for (const { name, closed, field } of todo) { // the loop also reads what is added in it
    if (at.get(name).some((place) => looseAt(place, closed, field))) return true;
  }
  return false;
}

/* Whether a parser cite at `at` (its walk entry and line) names the schema the handler of `candidate` parses, given
 * the data_shape cite (its {cite, file} result and line). */
async function parserNamesParsed(root, files, candidate, at, shape, cache) {
  const m = typeof candidate === "string" ? /^(.*):([1-9][0-9]{0,6})$/.exec(candidate) : null;
  const own = m ? walkedFile(files, m[1]) : null;
  if (!own) return false;
  if (own.path !== at.file.path) return true; // another file: core holds it (own file only)
  const asRead = await fileLines(root, own, cache);
  if (!asRead) return false;
  const read = withoutBlocks(asRead);
  if (hidesName(read)) return false;
  if (read[at.line - 1].trim() === "" && asRead[at.line - 1].trim() !== "") return false; // a line inside a comment
  const shapeLine = shape.cite === "ok" && shape.file.path === own.path ? shape.line : Number(m[2]);
  const lo = Math.min(Number(m[2]), shapeLine);
  const hi = Math.max(Number(m[2]), shapeLine);
  const lines = plainWords(read, lo, hi);
  const cited = lines[at.line - 1];
  if (KEEPS.test(cited)) return false;
  // T29 A1 CH-C10-2: a schema built on the cited line is read to its end, named or not (an anonymous inline
  // z.object(...) with .passthrough() on the next line).
  const name = builds(cited) ? declaredName(cited) : null;
  if (builds(cited) && KEEPS.test(declarationText(lines, at.line - 1))) return false;
  const body = lines.slice(lo - 1, hi).map(code);
  // P2 T29-C203 med 2: the handler makes the cited schema loose where it uses it (Input.passthrough().parse(...)), on
  // the line or on the call chain's next lines.
  const { joi, sets } = PLAIN.get(read) ?? {};
  if (joi && (sets || joiErrorUnread(lines, body) || optionsUnread(lines, body.join("\n"), PLAIN.get(read).text))) return false;
  if (body.some((line) => /\ballowUnknown\b(?!["']?\s*:\s*false\b)/.test(line))) return false; // Joi's, in any call's options (T29 A1F9)
  if (name && body.some((line, k) => word(name).test(line) && KEEPS.test(chainText(body, k)))) return false;
  // Inside the handler, a cite with no name to follow (an anonymous schema, a line inside one) is failed when any
  // handler line keeps unknown keys: which schema that line makes loose is not read here (T29 A1 CH-C10-2).
  // A cite with no name inside the handler (the parse call, Loose.parse(...)) fails when it names a schema this file
  // declares that keeps unknown keys (T29 A1 CH-C10-2).
  if (lo <= at.line && at.line <= hi) {
    // A schema named here may take in a loose one (z.object({...}).merge(Open)): only this declaration is read, since
    // another handler may use the same name.
    if (name !== null) return !namesLoose(lines, [], at.line - 1);
    if (body.some((line) => KEEPS.test(line))) return false;
    // The whole statement: a call's options may stand on its next lines. A line that is a field's is only that field.
    const statement = declarationText(lines.slice(0, hi), at.line - 1);
    if (!/^\s*["']?[\w$]+["']?\s*:/.test(statement) && takesAny(statement)) return false;
    return !namesLoose(lines, [statement]);
  }
  if (!name) return false;
  // T29 A1F3: a loose schema the handler also uses fails the cite, however the file declares it.
  if (namesLoose(lines, body)) return false;
  const schemas = new Set(lines.filter(builds).map(declaredName).filter((n) => n !== null));
  const file = declaredIn(lines);
  for (const later of file.later.values()) { // built later on a line (P5 T29-C368 low 2)
    for (const { name: other, k, col } of later) if (builds(valueAt(file, k, col) ?? "")) schemas.add(other);
  }
  const used = [...schemas].filter((n) => body.some((line) => word(n).test(line)));
  return used.length === 1 && used[0] === name;
}

/* The contract's rules, fields and values, from the synced contracts/fact_schema.json (core enums.FACT_*). */
const FACT_SCHEMA = JSON.parse(readFileSync(new URL("./contracts/fact_schema.json", import.meta.url), "utf8"));
const DOC_SCHEMA = JSON.parse(readFileSync(new URL("./contracts/fact_document.schema.json", import.meta.url), "utf8"));
export const FACT_FIELDS = Object.freeze(Object.fromEntries(Object.entries(FACT_SCHEMA.rules)
  .map(([rule, spec]) => [rule, Object.freeze(Object.keys(spec.fields))])));
export const FACT_VALUES = Object.freeze(Object.fromEntries(Object.values(FACT_SCHEMA.rules)
  .flatMap((spec) => Object.entries(spec.fields).map(([field, about]) => [field, Object.freeze([...about.values])]))));
const LIST_FIELDS = new Set(Object.values(FACT_SCHEMA.rules)
  .flatMap((spec) => Object.entries(spec.fields).filter(([, about]) => "columns" in about).map(([field]) => field)));
const UNKNOWN = "unknown";
const ROW = DOC_SCHEMA.properties.cited_facts;
const MAX_ROWS = ROW.maxItems;
const MAX_COLUMNS = ROW.items.properties.column_names.maxItems;
const LOCATION = new RegExp(ROW.items.properties.candidate.anyOf[0].pattern);
const LOCATION_MAX = ROW.items.properties.candidate.anyOf[0].maxLength;
const PG_NAME = new RegExp(ROW.items.properties.column_names.items.pattern);
// T29 A1 CH-C11-1: a plain catalog name by the one rule catalogfacts and captures use (ids.plainNamePart), so a part
// the catalog sends hashed is never sent here as written (the row has no hashed form: the record drops, a list is unknown)
const plainName = (n) => typeof n === "string" && PG_NAME.test(n) && plainNamePart(n);
const located = (s) => s.length <= LOCATION_MAX && LOCATION.test(s);

/* A candidate as the row carries it, or null to drop the record. An authz or write_fields candidate is a handler's
 * path:line in a walked file, the line inside it, sent through sentPath; an rls candidate is schema.table, each part
 * a plain catalog name (no hashed form fits the row, so any other name drops the record). */
async function sentCandidate(root, files, key, rule, c, cache) {
  if (typeof c !== "string") return null;
  if (rule === "rls") {
    const parts = c.split(".");
    return parts.length === 2 && parts.every(plainName) ? c : null;
  }
  const m = /^(.*):([1-9][0-9]{0,6})$/.exec(c);
  const f = m ? walkedFile(files, m[1]) : null;
  if (!f) return null;
  const lines = await fileLines(root, f, cache);
  if (!lines || Number(m[2]) > lines.length) return null;
  const sent = `${sentPath(key, f.path)}:${m[2]}`;
  return located(sent) ? sent : null;
}

/* One field's value as the row carries it: [value, column_names]. Off the list, or a column that isn't a plain
 * catalog name (or reads as a record value), is unknown: never in the project's favour. */
function rowValue(field, given) {
  if (LIST_FIELDS.has(field)) {
    if (!Array.isArray(given) || given.length > MAX_COLUMNS || !given.every(plainName)) return [UNKNOWN, []];
    return [FACT_VALUES[field][0], [...new Set(given)]];
  }
  return [typeof given === "string" && FACT_VALUES[field].includes(given) ? given : UNKNOWN, []];
}

/* cited_facts' share of the fact document (T29-P1-C73, P3 C96, P2 C70). The section is built before fitToSize, which
 * cuts matches to fit MAX_DOCUMENT_BYTES, so without a share a long facts list could push out the inspector's own
 * matches. Matches come first. */
export const CITED_FACTS_MAX_BYTES = 1_000_000;

/* The assistant's fact records -> {rows, dropped}: cited_facts rows in record and field order. A record whose rule or
 * candidate the contract doesn't allow is dropped as bad (not counted). Whole candidates are kept in record order while
 * their rows fit both maxBytes (the rows' JSON) and maxRows (the schema's maxItems); from the first that doesn't fit,
 * every later record is dropped, and the good ones are counted in `dropped`. A candidate is never cut part way, so the
 * same input keeps the same rows.
 * `root` is the walked root's absolute path, `files` its walk entries by path, `key` the install key. */
export async function citedFacts(root, files, key, records, { maxBytes = CITED_FACTS_MAX_BYTES, maxRows = MAX_ROWS } = {}) {
  const rows = [];
  const list = Array.isArray(records) ? records : [];
  const cache = new Map();
  let rowBytes = 0; // the kept rows' JSON, without the array's brackets and commas
  for (let i = 0; i < list.length; i += 1) {
    const rec = list[i];
    if (!rec || typeof rec !== "object" || !Object.hasOwn(FACT_FIELDS, rec.rule)) continue;
    const candidate = await sentCandidate(root, files, key, rec.rule, rec.candidate, cache);
    if (candidate === null) continue;
    const own = [];
    const checked = {};
    for (const field of FACT_FIELDS[rec.rule]) {
      const fact = rec[field] && typeof rec[field] === "object" ? rec[field] : {};
      const [value, columnNames] = rowValue(field, fact.value);
      let { cite, file } = value === UNKNOWN ? { cite: "none" } : await checkCitation(root, files, fact, cache);
      checked[field] = { cite, file, line: fact.line };
      if (cite === "ok" && rec.rule === "write_fields" && field === "parser" && value === "strips_unknown_keys"
          && !await parserNamesParsed(root, files, rec.candidate, { file, line: fact.line },
            checked.data_shape ?? { cite: "none" }, cache)) cite = "failed";
      const at = cite === "ok" ? `${sentPath(key, file.path)}:${fact.line}` : null;
      if (at !== null && !located(at)) cite = "failed"; // a sent path too long for a location
      own.push({ rule: rec.rule, candidate, field, value, column_names: columnNames, cited_at: cite === "ok" ? at : null, cite });
    }
    const ownBytes = own.reduce((n, r) => n + Buffer.byteLength(JSON.stringify(r), "utf8"), 0);
    const n = rows.length + own.length;
    if (n > maxRows || 2 + rowBytes + ownBytes + (n - 1) > maxBytes) {
      return { rows, dropped: 1 + await goodRecords(root, files, key, list.slice(i + 1), cache) };
    }
    rows.push(...own);
    rowBytes += ownBytes;
  }
  return { rows, dropped: 0 };
}

/* How many of `records` are good: a rule the contract allows and a candidate sentCandidate accepts. Bad records past
 * the cut are dropped as bad, so they are not counted as dropped for size (P2 C72 low 1). */
async function goodRecords(root, files, key, records, cache) {
  let n = 0;
  for (const rec of records) {
    if (!rec || typeof rec !== "object" || !Object.hasOwn(FACT_FIELDS, rec.rule)) continue;
    if (await sentCandidate(root, files, key, rec.rule, rec.candidate, cache) !== null) n += 1;
  }
  return n;
}

/* The rows alone (citedFacts' rows). */
export async function citedFactRows(root, files, key, records, limits) {
  return (await citedFacts(root, files, key, records, limits)).rows;
}

/* The local note for candidates dropped past the share: a count, no names, never sent. */
export const droppedFactsNote = (n) => `${n} fact record${n === 1 ? " was" : "s were"} left out of the fact document: `
  + `the facts sent were over their share (${CITED_FACTS_MAX_BYTES.toLocaleString("en-US")} bytes or ${MAX_ROWS.toLocaleString("en-US")} rows), so the `
  + "inspector kept whole records in the order given while they fit. Custosa reads each left-out candidate as a missing fact.";
