/* A default set of provider secret patterns, a starting point until the rules shipped in the package
 * (queries/secrets.yml) supply them.
 *
 * Each pattern is {rule_id, regex, validate?, normalize?, placeholders?, fileContext?}.
 * - regex matches a secret VALUE, never a key name: every pattern is anchored on a provider prefix or a named context
 *   (aws_secret_access_key=, SUPABASE_JWT_SECRET=) plus a minimum length of value characters, with lookarounds so the
 *   match cannot sit inside a longer token. When the regex has a named group `secret`, only that group is the secret
 *   (and the finding's line is the line where it starts); otherwise the whole match is. The secret group must end the
 *   match: anything that has to follow it is written as a lookahead, which gives its exact position without the
 *   slow d flag. Several patterns may share a
 *   rule_id (one rule, several shapes).
 * - validate(secret, {groups, line, before, after, memo}) is an optional extra check that returns true for a
 *   real-looking secret; `groups` are the regex's named groups, `line` the text of the line holding the secret,
 *   `before` and `after` up to 4 KB of text on each side of it, and memo(name, fn) runs fn(whole file text) once per
 *   file (file-wide facts such as the hosts a file names). A validate that throws counts as a finding (fail closed).
 * - normalize(secret, context) optionally maps the secret to a canonical form before fingerprinting (a PEM key
 *   gives the same fingerprint whether its lines are real newlines, escaped \n, indented or split across string
 *   literals); context is what validate sees (before, after, ...).
 * - placeholders: true drops CLEAR documentation placeholders (isClearPlaceholder, isShapePlaceholder,
 *   isWordPlaceholder). Only provider tokens set it, never a human-chosen value such as a password, so a password
 *   like dummyPass77Q is still a finding.
 * - fileContext: a regex the whole file must match for the pattern to run (a Twilio key SID only in a file that
 *   names Twilio). Also used as a cheap hint for patterns with no literal prefix.
 * - ending(after): how a match ends, from up to 256 characters after it: "complete", "quote" (a closing quote comes
 *   first: resolved against the joined view) or "incomplete" (the file is reported as truncated). Used for PEM keys.
 * - fallback: true marks a generic pattern whose finding is dropped when a specific rule's hit on the same line has
 *   the same fingerprint or overlaps its match.
 * - inspectorOnly: true marks a pattern the hosted rule set's secrets.yml doesn't carry yet (rules-sync.test.mjs).
 * - pathContext: a regex the file's name (its last path segment) must match for the pattern to run (config files
 *   only). validate also gets `path`, the whole path as passed to the scanner.
 * - location: true fingerprints the finding's location (rule_id, path and line) instead of its value (a
 *   human-chosen password under a config key; nothing about the value is sent, not even keyed). Such a pattern does
 *   not run on the joined view.
 *
 * Every pattern's match is bounded (no unbounded repetition), which the windowed scan in secrets.mjs relies on.
 *
 * Known limits (not detected):
 * - Kubernetes Secret manifests: values under `data:` are base64 encoded, so a key, password or PEM there is not
 *   recognised (`stringData:` values are plain and are scanned).
 * - Secrets encoded in other ways: base64 or hex blobs, URL-encoded whole values, values split by code that is not a
 *   plain string concatenation (template literals with ${}, arrays joined at run time, string builders).
 * - A quoted value containing spaces or # after a config key (DB_PASSWORD="a b#c") is cut at the first such character.
 * - A database URL password containing an unencoded @ is cut at the first @ (an unencoded // is fine).
 * - A well-known default password under a config key (POSTGRES_PASSWORD: postgres) is a finding only when the same
 *   file names a non-loopback host (a database URL, DB_HOST and the like, or a compose port published on all
 *   interfaces); in a file that names no host at all it is taken as local.
 * - Host detection for those defaults reads env, properties, YAML (compose ports, nested database mappings) and JSON
 *   compose. A YAML alias for ports (ports: *name) is not resolved and counts as published on all interfaces. Hosts
 *   only in TOML tables, XML, HCL or code (a host built at run time) are not seen.
 * - UTF-16 or UTF-32 text without a byte-order mark is read as UTF-8; runs of NUL-interleaved ASCII in it (one NUL per
 *   character for UTF-16, three for UTF-32, either byte order) are scanned with those NULs removed, which recovers
 *   ASCII secrets (secrets.mjs, readableText). Non-ASCII text in it is not decoded.
 * - A PEM key with no END line is reported as truncated (incomplete), and its body stops at the first line that is not
 *   base64.
 * - A PEM key with a comment prefix is read when every line uses one of # // * ; > (mixed prefixes are accepted
 *   too); other prefixes are not.
 * - A PEM key longer than about 12 KB may be cut by the scan window; the file is then reported as truncated.
 * - Provider formats not listed here (other clouds, payment providers and SaaS tokens) until the shipped rules add
 *   them. */

import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";

// Appends items one by one: push(...items) overflows the call stack on very long lists.
const pushAll = (target, items) => { for (const item of items) target.push(item); return target; };

const decodeJwtPart = (part) => {
  try {
    return JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
  } catch {
    return null;
  }
};

/* Supabase's demo keys: iss "supabase-demo", HS256-signed with a published secret (the CLI's `supabase start`
 * default, or the self-hosted docker template's), so they grant nothing. A key that keeps that iss but is signed
 * with any other secret may be a live self-hosted key and stays a finding (T29-P3-C250). The published secrets are
 * a dated list in the rule set, rules/supabase_demo_secrets.json (core's build_ruleset DATA_FILES, T29 RS15), each
 * with its source and the day it was last checked there; the code holds none. A list that isn't a non-empty list of
 * string values of 32 or more characters is refused when it loads. Only the payload's iss and the signature are
 * read; the token is never kept. */
export function demoSecretsFrom(text) {
  let list;
  try {
    list = JSON.parse(text);
  } catch {
    throw new Error("rules/supabase_demo_secrets.json is not JSON");
  }
  const values = Array.isArray(list?.secrets) ? list.secrets.map((e) => e?.value) : [];
  if (values.length === 0 || !values.every((v) => typeof v === "string" && v.length >= 32)) {
    throw new Error("rules/supabase_demo_secrets.json: secrets must be a non-empty list of values of 32 or more characters");
  }
  return values;
}
export const SUPABASE_DEMO_SECRETS = Object.freeze(demoSecretsFrom(
  readFileSync(new URL("../../rules/supabase_demo_secrets.json", import.meta.url), "utf8")));
// Azurite's published development storage key (the emulator's default for devstoreaccount1), split so the package
// never holds it whole: it is not a secret (T29 RS14, C1030).
const AZURITE_PUBLISHED = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq" + "/K1SZFPTOtr/KBHBeksoGMGw==";

const isDemoKey = (token, payload) => {
  if (!payload || typeof payload !== "object" || payload.iss !== "supabase-demo") return false;
  const [header, body, signature] = token.split(".");
  return SUPABASE_DEMO_SECRETS.some((s) =>
    createHmac("sha256", s).update(`${header}.${body}`).digest("base64url") === signature);
};

/* A clear placeholder for a provider token: it contains "example" or a your_/your- token, a run of 8 or more x's,
 * or the whole value is short prefix words then a last segment of 4 or more x's (sk_live_xxxx, tok.XXXX,
 * sk-ant-api03-xxxx). Each prefix word is 1 to 8 letters and at most 2 digits. An x segment after random text is a
 * tail, not a placeholder: a random key whose alphabet holds - or _ can end in one, so it stays a finding (T29 RS15,
 * T29-P1-C668). A shorter all-x segment is chance even after prefix words (a Django key ends in _x about 1 time in
 * 1,250), so it is not one either (T29-P2-C419). */
const X_PLACEHOLDER = /^(?:[A-Za-z]{1,8}[0-9]{0,2}[_\-.])*[xX]{4,}$/;
export function isClearPlaceholder(secret) {
  if (/example/i.test(secret) || /(?:^|[^A-Za-z])your[_-]/i.test(secret) || /[xX]{8,}/.test(secret)) return true;
  return X_PLACEHOLDER.test(secret);
}

/* A provider token spelled in placeholder words (T29-P2-C186 low 1): YOURSECRETKEYHERE, REPLACEWITHYOURKEY,
 * PLACEHOLDER..., any case, separators ignored. Each word is 8 or more letters, so a random body of up to 250
 * characters holds one about 3e-10 of the time (changeme, the shortest, is most of it). A short word such as fake or
 * test is chance in a random body, so it is not one. Applied with isClearPlaceholder to the patterns that set
 * placeholders. */
const PLACEHOLDER_WORDS = new RegExp("placeholder|replace(?:me|with|this)|insertyour|keygoeshere|changeme" +
  "|your(?:secret|apikey|stripe|token|keyhere|livekey|privatekey|accesskey)" +
  "|(?:fake|dummy)(?:secret|apikey|stripe)", "i");
export function isWordPlaceholder(secret) {
  return PLACEHOLDER_WORDS.test(secret.replace(/[_\-.]/g, ""));
}

/* A provider token made up as a shape rather than drawn at random: some tail of it, starting within its first 12
 * characters (past a prefix such as AKIA, sk-proj- or SG.) and at least 12 long, is under 4 distinct characters, one
 * unit of up to 8 characters repeated, or an ascending run (0-9, a-z, A-Z; 9 to 0 counts as a step) broken at most
 * once per 8 characters. Each is far below 1e-9 for a random tail. A run beside random text is not a shape. Applied
 * with isClearPlaceholder to the patterns that set placeholders. */
export function isShapePlaceholder(secret) {
  for (let k = 0; k <= 12 && secret.length - k >= 12; k++) if (shaped(secret.slice(k))) return true;
  return false;
}

const shaped = (s) => {
  if (new Set(s).size < 4) return true;
  for (let n = 1; n <= 8 && n * 2 <= s.length; n++) {
    let repeats = true;
    for (let i = n; i < s.length && repeats; i++) repeats = s[i] === s[i - n];
    if (repeats) return true;
  }
  let breaks = 0;
  for (let i = 1; i < s.length; i++) if (!ascends(s[i - 1], s[i])) breaks++;
  return breaks <= Math.floor(s.length / 8) || inRuns(s);
};
/* Short ascending runs side by side, as a person types a fake (abc123def456..., ABCD1234EFGH5678; weak spots, P2
 * C829). The tail splits at ".", "_" and "-" (SendGrid's SG.<part>.<part>), and each part is 3 or more characters, every
 * one in an ascending run of 3 or more, but for at most 2 at the part's end (a typed fake cut to length, or a fixed
 * ending such as Anthropic's AA). The whole rest of a key must read so, not a part of it. The exact chance for a
 * uniform random tail (a DP over the last character, the run, the free end and the part's length;
 * ~/scratch/t29fake/exact2.py on P2): 7e-13 at 12 characters in base62, 4e-11 in base64url, 6e-11 in base32, and 5e-15
 * for a hex tail of 20, the shortest a 32-hex Twilio token gives. */
const inRuns = (s) => s.replace(/^[._-]/, "").split(/[._-]/).every((part) => { // a tail may start on a separator (sk-ant-api03-)
  if (part.length < 3) return false;
  let run = 1;
  for (let i = 1; i < part.length; i++) {
    if (ascends(part[i - 1], part[i])) run++;
    else if (run >= 3) run = 1;
    else return part.length - (i - run) <= 2; // a short run is only allowed in the part's last 2 characters
  }
  return true; // the last run may be short: the fake was cut to length
});
const ascends = (a, b) => (a === "9" && b === "0") ||
  (/^(?:[0-9]{2}|[a-z]{2}|[A-Z]{2})$/.test(a + b) && b.charCodeAt(0) === a.charCodeAt(0) + 1);


/* A variable reference or template slot standing in for a value, not a value: ${VAR}, ${{ secrets.X }}, $VAR (an
 * environment-style name, upper case, digits and underscores), $(cmd), <password>, [YOUR-PASSWORD], {{ pw }},
 * {password} or {settings.db_password} (format strings), %s, %(pw)s, '+pw+' (string concatenation), or a mask of
 * asterisks. A value that merely starts with $ or % (a URL-encoded or human-chosen password such as $ecretPw9) is not
 * one. */
export function isVariableReference(value) {
  if (!/^[$<[{%*"']/.test(value)) return false; // every form below starts with one of these
  return /^\$\{[^{}]*\}$/.test(value) || /^\$\{\{[^{}]*\}\}$/.test(value) || /^\$[A-Z_][A-Z0-9_]*$/.test(value) ||
    /^\$\([^)]*\)$/.test(value) || /^<[^<>]*>$/.test(value) || /^\[[^[\]]*\]$/.test(value) ||
    /^\{\{[^{}]*\}\}$/.test(value) || /^\{[A-Za-z_][A-Za-z0-9_.]*\}$/.test(value) || /^%s$/.test(value) ||
    /^%\([A-Za-z_][A-Za-z0-9_]*\)s$/.test(value) || /^(["'])\s*\+.*\+\s*\1$/.test(value) || /^\*+$/.test(value);
}

// Exact passwords that are documentation placeholders (compared whole and case-insensitively, never as substrings).
const PLACEHOLDER_PASSWORDS = new Set([
  "password", "pass", "changeme", "secret", "example", "your-password", "your_password", "yourpassword",
]);
// Well-known local defaults: not a finding when the host is loopback (a local-only default is not a leak).
const LOCAL_DEFAULT_PASSWORDS = new Set(["postgres", "password", "root", "admin", "example", "mysql", "guest"]);

/* Loopback hosts only. A docker-compose service name (db, postgres) is not loopback: it is reachable by name and its
 * password is a finding. An empty host means a local socket. */
export function isLoopbackHost(host) {
  const h = String(host ?? "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  return h === "" || h.startsWith("/") || h.startsWith("%2f") || h === "localhost" || h.endsWith(".localhost") || /^127(?:\.\d{1,3}){3}$/.test(h) ||
    h === "::1" || h === "0:0:0:0:0:0:0:1" || h === "host.docker.internal";
}

/* Whether a database host is reachable from outside the developer's own machines and networks (T29-P1-C677): a
 * public IPv4 or IPv6 address, or a valid DNS name of two or more labels whose last label is a top-level domain. Not
 * remote: loopback, a one-label name (a compose or Kubernetes service), private, link-local, shared and unspecified
 * addresses, local-only suffixes, the reserved documentation names (RFC 2606, RFC 6761), a placeholder label (or a
 * placeholder word as the registered name), loopback names (localtest.me, lvh.me), and anything that is not hostname
 * syntax (a regex such as [^>/]+ or a grammar such as [netloc]). An IPv4-mapped or IPv4-translated IPv6 address, in
 * any spelling, and a nip.io or sslip.io name read as the IPv4 address they carry (P3 C1080, C1109). */
const LOCAL_SUFFIX = /\.(?:local|localhost|localdomain|internal|intranet|lan|home|home\.arpa|corp|private|svc|cluster\.local|docker|test|invalid|example)$/;
const RESERVED_DOC_NAME = /(?:^|\.)example\.(?:com|net|org)$/;
// A label that is a placeholder wherever it sits (your-db-host, xxx, changeme), and a plain word that is one only as the
// registered name, the label just before the top-level domain (host.com, db.host.com; P3 C1080 low 1: in
// host.acme-health.com or db.server.acme-health.com it's a real subdomain).
const PLACEHOLDER_LABEL = /^(?:your[a-z0-9-]*|my-?(?:host|server|domain|db-?host)|db-?host|database-?host|xx+|placeholder|changeme)$/;
const PLACEHOLDER_NAME = /^(?:host|hostname|host-?name|server|server-?name|domain|ip|address)$/;
// A two-part public suffix (co.uk, com.au): the registered name is the label before it (P3 C1109 low 2: host.co.uk).
const SECOND_LEVEL = /^(?:co|com|net|org|ac|gov|edu|ne|or)$/;
const registeredName = (labels) => {
  const n = labels.length;
  return n >= 3 && /^[a-z]{2}$/.test(labels[n - 1]) && SECOND_LEVEL.test(labels[n - 2]) ? labels[n - 3] : labels[n - 2];
};
// Wildcard DNS that answers with the address written in the name (P3 C1080 low 3): the host reads as that address.
const ADDRESS_DNS = /^(?:.*?[.-])?(\d{1,3})[.-](\d{1,3})[.-](\d{1,3})[.-](\d{1,3})\.(?:nip\.io|sslip\.io|xip\.io)$/;
// Names that always point at loopback.
const LOOPBACK_DNS = /(?:^|\.)(?:localtest\.me|lvh\.me)$/;
// An IPv6 address as its eight 16-bit groups, or null when it isn't one. A dotted IPv4 tail fills the last two.
const v6Groups = (text) => {
  let s = text, v4 = null;
  const dotted = /^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/.exec(s);
  if (dotted) {
    v4 = dotted[2].split(".").map(Number);
    if (v4.some((n) => n > 255)) return null;
    s = `${dotted[1]}0:0`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const part = (x) => (x === "" ? [] : x.split(":"));
  const head = part(halves[0]), tail = halves.length === 2 ? part(halves[1]) : [];
  const fill = 8 - head.length - tail.length;
  if (halves.length === 2 ? fill < 1 : fill !== 0) return null;
  const groups = [...head, ...Array(halves.length === 2 ? fill : 0).fill("0"), ...tail];
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  const n = groups.map((g) => parseInt(g, 16));
  if (v4) [n[6], n[7]] = [(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]];
  return n;
};
// The IPv4 address an IPv4-mapped (::ffff:0:0/96) or IPv4-translated (::ffff:0:0:0/96) address carries, in any
// spelling (P3 C1080 low 2, C1109 low 1), or null.
const embeddedV4 = (v6) => {
  const n = v6Groups(v6);
  if (!n) return null;
  const mapped = n.slice(0, 5).every((g) => g === 0) && n[5] === 0xffff;
  const translated = n.slice(0, 4).every((g) => g === 0) && n[4] === 0xffff && n[5] === 0;
  return mapped || translated ? `${n[6] >> 8}.${n[6] & 255}.${n[7] >> 8}.${n[7] & 255}` : null;
};
const DNS_NAME = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;
const privateV4 = ([a, b]) => a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) ||
  (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
export function isRemoteHost(host) {
  const h = String(host ?? "").trim().toLowerCase().replace(/\.$/, "");
  if (isLoopbackHost(h)) return false;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (v4) {
    const o = v4.slice(1).map(Number);
    return o.every((n) => n <= 255) && !privateV4(o);
  }
  if (h.startsWith("[")) {
    const v6 = h.slice(1, -1);
    if (!h.endsWith("]") || !/^[0-9a-f:.]{2,45}$/.test(v6) || !v6.includes(":")) return false;
    const v4 = embeddedV4(v6);
    if (v4) return isRemoteHost(v4);
    // Global unicast only: 2000::/3, minus the documentation prefix 2001:db8::/32.
    return /^[23][0-9a-f]{0,3}:/.test(v6) && !/^2001:0?db8:/.test(v6);
  }
  const embedded = ADDRESS_DNS.exec(h);
  if (embedded) return isRemoteHost(embedded.slice(1, 5).join("."));
  if (!DNS_NAME.test(h) || LOCAL_SUFFIX.test(h) || RESERVED_DOC_NAME.test(h) || LOOPBACK_DNS.test(h)) return false;
  const labels = h.split(".");
  // A placeholder word as the top-level label (db.server, pg.host) is a template too (P3 C1109 low 2).
  return !labels.some((label) => PLACEHOLDER_LABEL.test(label)) && !PLACEHOLDER_NAME.test(registeredName(labels)) &&
    !PLACEHOLDER_NAME.test(labels[labels.length - 1]);
}

/* A password is a secret unless it is a variable reference, an exact placeholder word, or a well-known local default
 * on a connection whose hosts are ALL loopback (every host of a multi-host URL, ?host= and hostaddr= parameters,
 * and anything after a second @). hosts === null means no host is known (a config key): a local default is then
 * taken as local. */
const passwordIsSecret = (secret, hosts, path) => {
  if (isReference(secret, path)) return false;
  const lower = secret.toLowerCase();
  if (PLACEHOLDER_PASSWORDS.has(lower)) return false;
  if (!LOCAL_DEFAULT_PASSWORDS.has(lower)) return true;
  return hosts !== null && !hosts.every(isLoopbackHost);
};

const URL_REST = /^[^\s'"`<>]{0,2048}/;
// host:port, [v6]:port -> host.
const stripPort = (h) => (h.startsWith("[") ? h.slice(0, h.indexOf("]") + 1 || h.length) : h.split(":")[0]);
const paramHosts = (query) => {
  const out = [];
  const re = /(?:^|[?&;])(?:host|hostaddr)=([^&;#]*)/gi;
  let m;
  while ((m = re.exec(query)) !== null) pushAll(out, m[1].split(/,|%2C/i));
  return out;
};
const authorityHosts = (authority) => authority.split(/[@,]/).map(stripPort);

/* Hosts of user:PASSWORD@authority... : everything after the password's @ up to the path, split on , and @. */
function hostsAfterPassword(after) {
  const url = (URL_REST.exec(after.slice(1)) || [""])[0];
  const cut = url.search(/[/?#]/);
  const authority = cut === -1 ? url : url.slice(0, cut);
  const query = cut === -1 ? "" : url.slice(cut);
  return [...authorityHosts(authority), ...paramHosts(query.slice(query.indexOf("?") + 1))];
}

/* Hosts of scheme://[user@]authority/...?...password=PASSWORD... : the authority before the query (minus the user
 * part before the first @) and any host= parameter before or after the password. */
function hostsAroundQueryPassword(before, after) {
  const pre = before.slice(before.lastIndexOf("://") + 3);
  const cut = pre.search(/[/?#]/);
  let authority = cut === -1 ? pre : pre.slice(0, cut);
  const at = authority.indexOf("@");
  if (at !== -1) authority = authority.slice(at + 1);
  const query = (cut === -1 ? "" : pre.slice(cut)) + (URL_REST.exec(after) || [""])[0];
  return [...authorityHosts(authority), ...paramHosts(query.slice(query.indexOf("?") + 1))];
}

// A PEM line separator: a real newline, an escaped \n inside a JSON or env string, or a double-escaped \\n,
// optionally followed by indentation (YAML block scalars, Helm values), or spaces alone (a key pasted on one line).
// The two branches cannot overlap and every run is bounded, so a header followed by a long run of whitespace fails
// fast (no backtracking blowup). Proc-Type style header lines must end at a newline, which pins where each one stops.
// A line may also carry a comment prefix after its indentation (# , // , * , ; , > : a key pasted into a comment or a
// quoted reply). "//" needs a space after it, since a base64 line may itself start with "/".
// Newline escapes in strings: \n, \r\n, double-escaped \\n and \\r\\n, and \u000a, \x0a, \012.
const NL = String.raw`(?:\r?\n|\\\\r\\\\n|\\\\n|\\r\\n|\\n|\\u000[aA]|\\x0[aA]|\\012)`;
const COMMENT = String.raw`(?:[#;>*][ \t]{0,8}|\/\/[ \t]{1,8})?`;
// Trailing spaces or tabs before a newline are allowed everywhere (they neither drop nor cut a key), and up to two
// comment-only lines ("//", "#") may sit between key lines.
const NLW = String.raw`[ \t]{0,64}${NL}(?:[ \t]{0,64}(?:[#;>*]|\/\/)[ \t]{0,8}${NL}){0,2}`;
const SEP = String.raw`(?:${NLW}[ \t]{0,64}${COMMENT}|[ \t]{1,64})`;
// Body lines are bounded at 8192 characters (a one-line body included). A body chunk must be a whole line (end of
// line, a closing quote, or the end of text after it) or, on a space-separated one-line key, be followed by another
// chunk of 16 or more characters or the END line: prose after a key ("// see the docs") is never body. A chunk that is
// only "/" or "//" (a bare // comment prefix, or the prefix of the END line) is never body either. A chunk that
// reaches the 8192 bound is taken as it is; the base64 after it then marks the key as cut (pemEnding).
const BODY_START = String.raw`(?!\/\/?(?:[ \t\r\n\\]|$))`;
const BODY_END = String.raw`(?=[ \t]{0,64}(?:${NL}|["'\`,;]|$)|[ \t]{1,64}(?:-----END|[A-Za-z0-9+/]{16}))`;
const PEM = new RegExp(
  String.raw`-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----` +
  String.raw`(?:${NLW}[ \t]{0,64}${COMMENT}[A-Za-z0-9-]+: [^\r\n\\]{0,200}(?=${NL})){0,4}(?:${NLW})?` +
  String.raw`${SEP}${BODY_START}(?:[A-Za-z0-9+/]{8192}|[A-Za-z0-9+/]{40,8191}={0,2}${BODY_END})` +
  String.raw`(?:${SEP}${BODY_START}(?:[A-Za-z0-9+/]{8192}|[A-Za-z0-9+/]{1,8191}={0,2}${BODY_END})){0,400}`, "g");

/* What a PEM key is fingerprinted on: the first PEM_FINGERPRINT_BODY characters of its base64 body, with the header,
 * Proc-Type style lines, newlines, escaped newlines and indentation removed. The body of a key that is shorter is
 * used whole. A scan window always holds at least 12 KB after a match start, which covers 4096 body characters even
 * with 64 spaces of indentation and escaped newlines on every line, so the fingerprint is the same wherever the key
 * sits in a file and whether or not the window cut the rest of it. (Distinct keys differ well within 4096 body
 * characters: only the first few dozen are shared ASN.1 structure.) */
export const PEM_FINGERPRINT_BODY = 4096;
// Comment prefixes as COMMENT above, at the start of a trimmed line.
// A line that is only a prefix ("//", "#") becomes empty and is dropped.
const PEM_COMMENT = /^(?:[#;>*][ \t]*|\/\/(?:[ \t]+|$))/;
/* Line by line: escaped newlines become newlines, each line is trimmed and loses a comment prefix, every armour
 * header line (any line with a colon: Proc-Type:, DEK-Info:, Comment:, ...) and the BEGIN/END lines are dropped, and
 * the base64 of the rest is concatenated, up to PEM_FINGERPRINT_BODY characters. */
/* The BEGIN line right before the match and the END line after it both carry a "//" prefix. */
function blockCommented(context) {
  if (!context) return false;
  if (!/\/\/[ \t]*$/.test(context.before)) return false;
  const after = context.after;
  const end = after.indexOf("-----END");
  return end !== -1 && /\/\/[ \t]*$/.test(after.slice(0, end));
}
const normalizePem = (match, context) => {
  const lines = match.replace(/^-----BEGIN [A-Z0-9 ]*-----/, "")
    .replace(/\\\\r\\\\n|\\\\n|\\r\\n|\\n|\\u000[aA]|\\x0[aA]|\\012/g, "\n").split(/\r?\n/);
  const kept = [];
  for (const raw of lines) {
    const line = raw.trim().replace(PEM_COMMENT, "");
    if (line && !line.includes(":") && !line.includes("-----")) kept.push(line);
  }
  // "//" with no space is a comment prefix only when the whole block is commented: the BEGIN line, the END line and
  // every body line carry it. Body lines alone never decide it, since an encrypted key's body (ciphertext) can start
  // with "//".
  const slashes = kept.length > 0 && kept.every((line) => line.startsWith("//")) && blockCommented(context);
  let body = "";
  for (const line of kept) {
    for (const part of (slashes ? line.slice(2) : line).split(/[ \t]+/)) if (/^[A-Za-z0-9+/]+=*$/.test(part)) body += part;
    if (body.length >= PEM_FINGERPRINT_BODY) break;
  }
  return body.slice(0, PEM_FINGERPRINT_BODY);
};
/* How a PEM match ends, from the text after it: "complete" when the END line follows within up to eight blank
 * lines (separators, trailing spaces, escaped newlines and comment prefixes skipped), "quote" when a closing quote
 * comes first (a key that continues in a later string literal, or one whose string closes with no END line), and
 * "incomplete" otherwise (cut by a bound or a window's end, or no END line at all). The scanner flags "incomplete" as
 * truncated, and resolves "quote" against the joined view (secrets.mjs). A loop, not a regex: nested optional
 * whitespace runs would backtrack badly. */
const MAX_BLANK_LINES = 8;
function pemEnding(after) {
  // The newline ending the last body line, then at most MAX_BLANK_LINES blank lines: MAX_BLANK_LINES + 1 newlines.
  let i = 0, newlines = 0;
  const atLineStart = () => newlines > 0;
  const newline = (width) => {
    if (newlines === MAX_BLANK_LINES + 1) return false;
    newlines++;
    i += width;
    return true;
  };
  while (i < after.length) {
    const width = after.startsWith("\\\\r\\\\n", i) ? 6 : after.startsWith("\\\\n", i) ? 3
      : after.startsWith("\\r\\n", i) ? 4 : after.startsWith("\\n", i) ? 2 : after[i] === "\n" ? 1
        : /^\\(?:u000[aA]|x0[aA]|012)/.test(after.slice(i, i + 6)) ? (after[i + 1] === "u" ? 6 : 4) : 0;
    if (width) { if (newline(width)) continue; break; }
    const c = after[i];
    if (c === "\r" || c === " " || c === "\t") { i++; continue; }
    if (atLineStart() && (c === "#" || c === ";" || c === ">" || c === "*")) { i++; continue; }
    if (atLineStart() && after.startsWith("//", i)) { i += 2; continue; }
    break;
  }
  if (after.startsWith("-----END ", i)) return "complete";
  if (i < after.length && (after[i] === '"' || after[i] === "'" || after[i] === "`")) return "quote";
  return "incomplete";
}

/* NAME = value, NAME: value, "NAME": "value", NAME => value, NAME := value, or a YAML folded or literal block
 * (NAME: >- or NAME: |) with the value on the next indented line. Whitespace runs are bounded and stay on the line
 * (except the block form), so an empty NAME= never takes the next line as its value. */
// Up to 200 aligned spaces before the operator, and an optional type annotation of up to 120 characters (pydantic
// and dataclass settings: secret_key: str = "...", jwt_secret: Annotated[str, Field(min_length=32)] = "...").
const ASSIGN = String.raw`(?:["']?[ \t]{0,200}:[ \t]{0,40}[>|][-+]?[0-9]?[ \t]{0,40}\r?\n[ \t]{1,40}["']?|` +
  String.raw`["']?[ \t]{0,200}(?::[ \t]{0,40}[A-Za-z_][\w.[\]|, ()=]{0,120}?[ \t]{0,40}(?==))?(?::|=>?|:=)[ \t]{0,40}["']?)`;
const contextValue = (names, value, flags = "g") => new RegExp(
  String.raw`(?<![A-Za-z0-9])(?:${names})${ASSIGN}(?<secret>${value})`, flags);
/* T29 FP2: secret-shaped names (generic-named-secret). Any identifier ending in secret, in a key word (encryption
 * key, signing key, API key) or in a token word (access token, bot token), in any case and with _ or - or none. The
 * name starts where an identifier does (never after its own _ or -), and the prefix is one character class of at most
 * 80, so each identifier costs one bounded pass, never a split search. */
const NAMED_SECRET_NAMES = String.raw`(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{0,80}?(?:secret|` +
  String.raw`(?:encryption|encrypt|signing|sign|private|master|hmac|cipher|crypto|api|access|auth|app|client|webhook|license|session|cookie|secret)[_-]?key|` +
  String.raw`(?:api|access|auth|bearer|refresh|bot|webhook|secret|service|admin|master|personal[_-]?access)[_-]?token)` +
  // generic-app-secret's names fail here, before the value is read. That rule reads them only at a word start
  // (APP_JWT_SECRET, jwtSecret), so a name glued to a prefix goes on to namedElsewhere, which keeps the camelCase
  // ones (appJwtSecret, authSecretKey; T29 A1 CH-C16-6).
  String.raw`(?<!(?<![A-Za-z0-9])(?:jwt[_-]?secret|secret[_-]?key|session[_-]?secret))`;
const NAMED_SECRET_VALUE = String.raw`[^\s"'\x60#,;]{24,512}`;
const NAMED_SECRET_HINT = /secret|key|token/i;
// Names another rule reads (generic-app-secret's, config-password's client_secret in a config file and a YAML key
// named secret alone, the AWS and Supabase names), and names public by design.
const APP_SECRET_SUFFIX = /(?:jwt[_-]?secret|secret[_-]?key|session[_-]?secret)$/i;
/* generic-app-secret reads its suffix only at a word start (JWT_SECRET, APP_JWT_SECRET, jwtSecret). The same suffix
 * glued to a prefix is read here, whatever the case: at a camelCase hump (appJwtSecret, authSecretKey; T29 A1
 * CH-C16-6), and with no hump (appjwtsecret, APPJWTSECRET, DBSecretKey, xsessionsecret; T29-P5-C140 med 2). The
 * no-hump read takes only a suffix written as one word: a snake or kebab suffix glued with no hump (Xjwt_secret,
 * appjwt_secret) stays neither rule's, as before, so a line's generic-app-secret finding stays its only one (C1837).
 * A glued name with no hump has its capital run split before the next word (PUBLICSecretKey: PUBLIC Secret Key)
 * for the public-by-design test, so a public word there is still read as one. */
const namedElsewhere = (name) => {
  if (/service[_-]?role/i.test(name)) return true;
  const m = APP_SECRET_SUFFIX.exec(name);
  if (!m) return false;
  if (m.index === 0 || /[_-]/.test(name[m.index - 1])) return true;
  if (/[a-z0-9]/.test(name[m.index - 1]) && /[A-Z]/.test(name[m.index])) return false;
  if (/[_-]/.test(m[0])) return true;
  return namedPublicOrElsewhere(name.replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2"));
};
/* The name's words, split at _ and - and at camelCase humps (NEXT_PUBLIC_X, anonKey), lower case. The public-by-design
 * test reads whole words, so CANONICAL_SIGNING_KEY and REPUBLIC_API_KEY are still read (P3 C1185 lows 1 and 2). An aws
 * or supabase first word is not left out: the AWS and Supabase rules read only their own names, and on a name both
 * know, the specific rule wins the fallback order (P3 C1188 med 1). */
const nameWords = (name) => name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase().split(/[_-]+/).filter(Boolean);
const NAMED_PUBLIC_WORDS = new Set(["public", "publishable", "anon"]);
const NAMED_PUBLIC_PREFIX = /^(?:vite|expo|gatsby|nuxt|react app|vue app)(?: |$)/;
const namedPublicOrElsewhere = (name) => {
  const words = nameWords(name);
  return words.some((w) => NAMED_PUBLIC_WORDS.has(w)) || NAMED_PUBLIC_PREFIX.test(words.join(" "));
};
const namedSecretIsMine = (name, path) => !namedElsewhere(name) && !namedPublicOrElsewhere(name) &&
  !(/^client[_-]?secret$/i.test(name) && CONFIG_FILE.test(path)) && !(/^secret$/i.test(name) && YAML_FILE.test(path));
// The value test generic-app-secret uses, plus a ${...} or $NAME read, a whole env(NAME) even when quoted (the Supabase
// CLI's config.toml reads "env(NAME)" from the environment), and a publishable key (pk_, sb_publishable_, Mailgun's
// pubkey- validation key) or anon JWT.
const namedSecretValue = (secret, ctx) => {
  const quoted = /["'`]/.test(ctx.text[ctx.index - 1] ?? "");
  return looksRandom(secret) && !isVariableReference(secret) && !/^\$[{A-Za-z_]/.test(secret) &&
    !/^env\([A-Za-z_][A-Za-z0-9_]*\)$/.test(secret) &&
    !((CONFIG_FILE.test(ctx.path) && !SOURCE_FILE.test(ctx.path)) || quoted ? isCodeValue(secret, quoted)
      : isCodeReference(secret.replace(/[!?]+$/, ""))) &&
    !isClearPlaceholder(secret) && !PLACEHOLDER_PASSWORDS.has(secret.toLowerCase()) && !isNamedPlaceholder(secret) &&
    !/^(?:pk[._]|sb_publishable_|pubkey-)/.test(secret) && !publicJwt(secret);
};
// Source files, where a value may be code: env.ts and config.env.js match CONFIG_FILE by name, but a zod schema
// (API_KEY: z.string().min(1)) or process.env.X! there is code.
const SOURCE_FILE = /\.(?:[cm]?[jt]sx?|py|rb|go|java|kt|php|cs|rs|swift|scala|exs?)$/i;
/* Documentation values under a secret name: a cut value (eyJhbGci..., a trailing ... or …), a phrase that says what to
 * put there (generate-with-openssl-rand, any_32_character_string_here, change-this-in-production), words and numbers
 * only (herhangi_32_karakterlik_bir_deger), and Telegram's documented example token. */
const NAMED_HINT_WORDS = /(?:^|[-_.\s])(?:here|generate[sd]?|change[-_]?(?:this|me|it)|replace|example|sample|dummy|placeholder|your|minimum|characters?|string|random|todo|fixme)(?=[-_.!\s]|$)/i;
const isNamedPlaceholder = (v) => /\.\.\.$|\u2026/.test(v) || NAMED_HINT_WORDS.test(v) ||
  /^(?:(?:[a-z]+|[0-9]+)[-_]){3,}(?:[a-z]+|[0-9]+)[!.]*$/.test(v) || v.includes("ABC-DEF1234ghIkl");
/* A name/value pair: {"name": "NAME", "value": "..."} (ECS task definitions) or a Kubernetes env entry
 * (- name: NAME, then value: ... on the next line). */
const W40 = String.raw`\s{0,40}`;
const nameValue = (names, value, flags = "gi") => new RegExp(
  String.raw`["']?\bname["']?${W40}[:=]${W40}["']?(?:${names})["']?${W40},?${W40}(?:-[ \t]{0,40})?["']?value["']?` +
  String.raw`${W40}[:=]${W40}["']?(?<secret>${value})`, flags);

// AWS secret access key names, with any prefix (PROD_, NEXT_) and up to three suffix segments (_PROD), any case,
// underscores or dashes: AWS_SECRET_ACCESS_KEY, aws-secret-access-key, awsSecretAccessKey, SecretAccessKey.
const AWS_SECRET_NAMES = String.raw`(?:aws[_-]?)?secret[_-]?access[_-]?key(?:[_-][A-Za-z0-9]{1,32}){0,3}|aws[_-]?secret[_-]?key|` +
  String.raw`cloud\.aws\.credentials\.secret-key`;
// fileContext hints: a pattern with no literal prefix (a context or name list) only runs on files containing its
// hint, which keeps unrelated large files cheap.
const AWS_HINT = /secret.?access.?key|secret-key|aws.?secret/i;
const AWS_SECRET_VALUE = String.raw`[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])`;
// Terraform: secret_key = "..." counts only inside a provider "aws" block (no closing brace between the block's start
// and the key) or with an access_key within three lines before or after. Checked in validate on the bounded context,
// not in the regex, so the scan stays linear.
const TF_SECRET = /(?<![A-Za-z0-9_])secret_key[ \t]{0,40}=[ \t]{0,40}"(?<secret>[A-Za-z0-9/+]{40})(?=")/g;
const lastLines = (text, n) => { let i = text.length; while (n-- > 0 && i > 0) i = text.lastIndexOf("\n", i - 1); return text.slice(Math.max(i, 0)); };
const firstLines = (text, n) => { let i = -1; while (n-- > 0) { i = text.indexOf("\n", i + 1); if (i === -1) return text; } return text.slice(0, i); };
const terraformAws = (before, after) => {
  const k = before.lastIndexOf("provider");
  if (k !== -1 && /^provider\s{1,40}"aws"\s{0,40}\{/.test(before.slice(k, k + 100)) && !before.includes("}", k)) return true;
  return /(?<![A-Za-z0-9_])access_key[ \t]{0,40}=/.test(lastLines(before, 4) + "\n" + firstLines(after, 4));
};

/* scheme://user:password@host for one family of database URLs (any case, an optional +driver such as
 * postgresql+psycopg2 or mongodb+srv), plus the same family's ?password= / &password= query form (JDBC and
 * libpq URLs). The hosts for the loopback check are read from the text around the password. The password may hold
 * an unencoded // (userinfo runs to the @ before the host); an unencoded @ ends it. */
/* (?=(?<name>body))\k<name>: matches body greedily and never backtracks into it (JS has no possessive quantifiers;
 * a lookahead is atomic). Used where a failed match would otherwise retry every shorter length. */
const atomic = (name, body) => String.raw`(?=(?<${name}>${body}))\k<${name}>`;

/* A run of characters outside `excluded` that never contains "//": on text such as postgres://postgres://... the
 * URL path run stops at the next scheme instead of running to its length limit from every start. */
const NO_SLASH_SLASH = (excluded, range) => String.raw`(?:[^${excluded}/]|/(?!/)){${range}}`;

/* With remote_id, a URL naming a remote host (isRemoteHost, any of its hosts) is reported under remote_id and every
 * other one under rule_id; the two validates exclude each other, so a match gives one finding. The fingerprint is
 * of the password either way. */
const urlPassword = (rule_id, schemes, remote_id = null) => {
  const userinfo = new RegExp(String.raw`(?<![A-Za-z0-9+.-])(?:jdbc:)?(?:${schemes})(?:\+[A-Za-z0-9_]+)?:\/\/` +
    atomic("user", String.raw`[^\s:/@'"\`]{0,128}`) + ":" + atomic("secret", String.raw`[^\s@\`]{1,256}`) + "(?=@)",
    "gi");
  const query = new RegExp(String.raw`(?<![A-Za-z0-9+.-])(?:jdbc:)?(?:${schemes})(?:\+[A-Za-z0-9_]+)?:\/\/` +
    atomic("path", NO_SLASH_SLASH(String.raw`\s'"\`?#`, "0,256")) + String.raw`\?(?:[^\s'"\`#]{0,512}?[&;])?password=(?<secret>[^\s&'"\`;#]{1,256})`, "gi");
  const shapes = [
    [userinfo, (secret, { after }) => hostsAfterPassword(after)],
    [query, (secret, { before, after }) => hostsAroundQueryPassword(before, after)],
  ];
  const pattern = (id, regex, hostsOf, remote) => Object.freeze({
    rule_id: id,
    regex,
    validate: (secret, ctx) => {
      const hosts = hostsOf(secret, ctx);
      return passwordIsSecret(secret, hosts) && (remote === null || hosts.some(isRemoteHost) === remote);
    },
  });
  if (remote_id === null) return shapes.map(([regex, hostsOf]) => pattern(rule_id, regex, hostsOf, null));
  return shapes.flatMap(([regex, hostsOf]) => [
    pattern(remote_id, new RegExp(regex.source, regex.flags), hostsOf, true),
    pattern(rule_id, regex, hostsOf, false),
  ]);
};

/* Every database host a file names, so a default password under a config key is reported when any of them is not
 * loopback. One linear pass per regex, once per file. Counted as hosts:
 * - hosts in database URLs (JDBC included, every host of a multi-host URL, host= parameters);
 * - settings named *_HOST, *_HOSTNAME or *_SERVER for a database (DB_HOST, PGHOST, POSTGRES_SERVER), properties-style
 *   *.host= / *.hostname= keys (db.host=, spring.data.redis.host=), and libpq DSN host= / hostaddr= anywhere;
 * - compose ports: a port published with no host or with 0.0.0.0 in any form (short "5432", "5432:5432",
 *   "${PG_PORT:-5432}:5432", flow ["5432:5432"], long form published: 5432 without a loopback host_ip) and
 *   network_mode: host count as published on all interfaces (0.0.0.0).
 * An interpolation with a default (${DB_HOST:-db.prod.example.com}) counts as its default; one without a default is
 * unknown and ignored. */
const INTERP = /\$\{[A-Za-z_][A-Za-z0-9_]{0,100}(?::?[-=]([^}]{0,256}))?\}/g;
const UNKNOWN = "\u0001";
const resolveInterp = (value) => value.replace(INTERP, (_, def) => def ?? UNKNOWN);
// Host values are trimmed (" db.prod " counts) and lose a trailing backslash left by a JSON-escaped path (\/).
const hostsFrom = (list) => list.split(",").map((h) => stripPort(h.trim().replace(/\\+$/, "").trim()))
  .filter((h) => !h.includes(UNKNOWN) && !/^\$[A-Za-z_]/.test(h));

const DB_URL_IN_FILE = /(?:jdbc:)?(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?)(?:\+[A-Za-z0-9_]{1,32})?:(?:\\?\/){2}((?:\$\{[^}\s]{0,256}\}|[^\s'"`<>/?#])*)([^\s'"`<>]{0,2048})/gi;
const HOST_SETTING = /(?<![A-Za-z0-9])(?:[A-Za-z0-9]{1,40}_)?(?:DB|DATABASE|PG|POSTGRES|POSTGRESQL|MYSQL|MARIADB|MONGO|MONGODB|REDIS)_?(?:HOST(?:NAME|ADDR)?|SERVER|ADDR(?:ESS)?)(?![A-Za-z0-9_])["']?[ \t]{0,200}[:=][ \t]{0,40}["']?[ \t]{0,40}((?:\$\{[^}\s]{0,256}\}|[^\s"'#;])+)/gi;
const DOTTED_HOST = /(?<![\w.-])(?:[\w-]{1,64}\.){1,8}host(?:name|addr)?[ \t]{0,200}[:=][ \t]{0,40}["']?[ \t]{0,40}((?:\$\{[^}\s]{0,256}\}|[^\s"'#;])+)/gi;
const LIBPQ_HOST = /(?:^|[\s'"?&;])(?:host|hostaddr)=((?:\$\{[^}\s]{0,256}\}|[^\s'"&;#])+)/g;
const NETWORK_HOST = /(?:^|\n)[ \t]*network_mode[ \t]*:[ \t]*["']?host["']?[ \t]*(?:#[^\n]*)?(?=\r?\n|$)|"network_mode"[ \t\r\n]{0,40}:[ \t\r\n]{0,40}"host"/;
// JSON compose: "ports": [ ... ] (short specs as strings or numbers, or long-form objects).
const JSON_PORTS = /"ports"[ \t\r\n]{0,40}:[ \t\r\n]{0,40}\[([^\]]{0,8192})\]/g;
// A YAML mapping for a database (database:, db:, datasource:, postgres:, redis:, ...): its nested host keys count.

/* A compose port spec ("5432", "5432:5432", "127.0.0.1:5432:5432", "[::1]:5432:5432", "${PG_PORT:-5432}:5432",
 * optionally /tcp) gives the interface it is published on: its host part, or 0.0.0.0. */
function portSpecHost(spec) {
  const v = resolveInterp(spec.trim().replace(/^["']|["']$/g, "")).replace(/\/(?:tcp|udp|sctp)$/i, "");
  if (v.startsWith("[")) return v.slice(0, v.indexOf("]") + 1) || "0.0.0.0";
  const parts = v.split(":");
  return parts.length >= 3 && parts[0] !== "" ? parts[0] : "0.0.0.0";
}

/* The interfaces a list of short port specs ("5432:5432", 6379, ...) is published on, one per non-empty spec. */
const specHosts = (list) => list.split(",").filter((spec) => spec.trim()).map(portSpecHost);

/* Ports published by a compose file: lines under a ports: key (list items, flow lists on one or more lines,
 * long-form items). ports: *alias refers to a list defined elsewhere, which is not resolved: it counts as published on
 * all interfaces. */
function composePortHosts(text) {
  const hosts = [];
  let inPorts = false, portsIndent = -1, item = null, flow = null;
  const endItem = () => {
    if (item && item.published) hosts.push(item.hostIp ?? "0.0.0.0");
    item = null;
  };
  for (const raw of text.split("\n")) {
    const line = raw.replace(/\r$/, "");
    if (flow !== null) { // a flow list continued over several lines, up to its ]
      const close = line.indexOf("]");
      flow += " " + (close === -1 ? line : line.slice(0, close));
      if (close !== -1 || flow.length > 8192) {
        pushAll(hosts, specHosts(flow));
        flow = null;
      }
      continue;
    }
    if (!line.trim() || /^\s*#/.test(line)) continue;
    const indent = line.length - line.trimStart().length;
    const ports = /^(\s*)ports\s*:\s*(.*)$/.exec(line);
    if (ports) {
      endItem();
      const rest = ports[2].replace(/\s+#.*$/, "").trim();
      if (rest.startsWith("*")) {
        hosts.push("0.0.0.0");
        inPorts = false;
      } else if (rest.startsWith("[") && !rest.includes("]")) {
        flow = rest.slice(1);
        inPorts = false;
      } else if (rest.startsWith("[")) {
        pushAll(hosts, specHosts(rest.replace(/^\[|\].*$/g, "")));
        inPorts = false;
      } else {
        inPorts = true;
        portsIndent = indent;
      }
      continue;
    }
    if (!inPorts) continue;
    const isItem = /^\s*-/.test(line);
    if (indent < portsIndent || (indent === portsIndent && !isItem)) { endItem(); inPorts = false; continue; }
    const body = isItem ? line.trimStart().slice(1).trim() : line.trim();
    if (isItem) endItem();
    const kv = /^([A-Za-z_]+)\s*:\s*(.*)$/.exec(body);
    if (kv && !/^["'$\[0-9]/.test(body)) {
      if (!item) item = { published: false, hostIp: null }; // a new list item (endItem cleared the last one)
      const value = kv[2].replace(/\s+#.*$/, "").trim().replace(/^["']|["']$/g, "");
      if (kv[1] === "published") item.published = true;
      if (kv[1] === "host_ip") item.hostIp = resolveInterp(value);
    } else if (isItem && body) {
      hosts.push(portSpecHost(body.replace(/\s+#.*$/, "")));
    }
  }
  endItem();
  if (flow !== null) pushAll(hosts, specHosts(flow));
  return pushAll(hosts, jsonPortHosts(text));
}

/* Ports published by a JSON compose file: "ports": [...] with short specs (strings or numbers), or long-form objects
 * that are published, on their host_ip or all interfaces. */
function jsonPortHosts(text) {
  const hosts = [];
  JSON_PORTS.lastIndex = 0;
  let m;
  while ((m = JSON_PORTS.exec(text)) !== null) {
    if (!m[1].includes("{")) {
      pushAll(hosts, specHosts(m[1]));
      continue;
    }
    // An object may hold ${...} interpolations (a host_ip of "${IP:-10.0.0.9}"): each is read as one unit, so its
    // braces neither end the object nor start one.
    for (const obj of m[1].match(/\{(?:[^{}$]|\$\{[^{}]{0,256}\}|\$(?!\{)){0,1024}\}/g) || []) {
      if (!/"published"/.test(obj)) continue;
      const ip = /"host_ip"[ \t\r\n]{0,40}:[ \t\r\n]{0,40}"([^"]{0,256})"/.exec(obj);
      hosts.push(ip ? resolveInterp(ip[1]) : "0.0.0.0");
    }
  }
  return hosts;
}

/* YAML host: / hostname: / hostaddr: / address: keys under any parent (or at the top level). The parent's name is
 * not checked: a host under an unrelated mapping (smtp:, feedback:) may make a default password a finding, which is
 * the safe direction; a database mapping with any name (mydb:, postgres14:, PrimaryDB:) is never missed. */
// [^\S\n] is any whitespace but a newline (NBSP, vertical tab and form feed included), also before the colon.
const YAML_HOST = /^[^\S\n]*-?[^\S\n]*["']?(?:host|hostname|hostaddr|address)["']?[^\S\n]*:[^\S\n]*["']?[^\S\n]*((?:\$\{[^}\s]{0,256}\}|[^\s"'#,])+)/gim;
function nestedYamlHosts(text) {
  const hosts = [];
  let m;
  YAML_HOST.lastIndex = 0;
  while ((m = YAML_HOST.exec(text)) !== null) pushAll(hosts, hostsFrom(resolveInterp(m[1])));
  return hosts;
}

function fileDbHosts(text) {
  const hosts = [];
  let m;
  DB_URL_IN_FILE.lastIndex = 0;
  while ((m = DB_URL_IN_FILE.exec(text)) !== null) {
    const authority = resolveInterp(m[1]);
    pushAll(hosts, hostsFrom(authority.slice(authority.lastIndexOf("@") + 1)));
    pushAll(hosts, paramHosts(resolveInterp(m[2]).slice(m[2].indexOf("?") + 1)).filter((h) => !h.includes(UNKNOWN)));
  }
  for (const re of [HOST_SETTING, DOTTED_HOST, LIBPQ_HOST]) {
    re.lastIndex = 0;
    while ((m = re.exec(text)) !== null) pushAll(hosts, hostsFrom(resolveInterp(m[1])));
  }
  pushAll(hosts, composePortHosts(text));
  pushAll(hosts, nestedYamlHosts(text));
  if (NETWORK_HOST.test(text)) hosts.push("0.0.0.0");
  return hosts;
}

/* libpq keyword form: host=h user=u password=PW dbname=d, password among other libpq keywords on the line. */
const LIBPQ_KEYS = "host|hostaddr|port|dbname|user|sslmode|connect_timeout";
/* Every host= and hostaddr= value on the line (comma lists split); none means a local socket. */
const libpqHosts = (line) => {
  const out = [];
  const re = /(?:^|[\s'"])(?:host|hostaddr)=([^\s'"]*)/g;
  let m;
  while ((m = re.exec(line)) !== null) pushAll(out, m[1].split(","));
  return out;
};

// Generic application secrets: a high-entropy value (24+ characters, at least two of lower case, upper case and
// digits) that is not a variable, a code reference (process.env.X, os.environ[...], settings.X) or a placeholder.
const looksRandom = (v) => v.length >= 24 &&
  [/[a-z]/, /[A-Z]/, /[0-9]/].filter((re) => re.test(v)).length >= 2;
const isCodeReference = (v) => /[()[\]]/.test(v) || /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$/.test(v);
/* A password value is code only when the whole value is a call of a known function (ENC(...) and DEC(...) of jasypt,
 * and getenv or env of an env-style name, getenv(DB_PW); no config format evaluates a bare lookup(, vault( or
 * secret(, and env(hunter2) is a password), an index on a known root (os.environ[X],
 * ENV[X], process.env[X]) or a dotted name on one (env., process.env., settings., config., os.environ.). A config file
 * evaluates nothing else, so Correct.Horse.Battery, Summer(2024) and Hunter2[99] are passwords. A bracket inside
 * a value is part of the password, and a quoted value is a string, never code. DEC(x) is jasypt's plaintext
 * waiting for jasypt:encrypt, a password; only an empty DEC() and an ENC(...) with no parentheses inside are code
 *. isCodeReference stays as it was
 * for the rules that also scan source code, where a capture cut at a quote (getOrThrow<string>() must read as code. */
const CODE_CALLS = String.raw`ENC\([^()\r\n]*\)|DEC\(\)|(?:(?:os\.|System\.)?getenv|env)\((?<q>["']?)[A-Z_][A-Z0-9_]*\k<q>\)`;
const CODE_ROOTS = String.raw`env|process\.env|settings|config|os\.environ|ENV`;
const CODE_VALUE = new RegExp(String.raw`^(?:${CODE_CALLS})$|^(?:os\.environ|ENV|process\.env|env)\[[^\]]*\]$|` +
  String.raw`^(?:${CODE_ROOTS})(?:\.[A-Za-z_$][\w$]*)+$`);
const isCodeValue = (v, quoted = false) => !quoted && CODE_VALUE.test(v);
// A whole known call (ENC(...), env(NAME)) quoted or not: jasypt decrypts a quoted ENC(...) and the Supabase CLI
// reads a quoted "env(NAME)", so quotes do not make these passwords. A quoted dotted name is a string (T29 A1 CH-C16-8).
const CODE_CALL_VALUE = new RegExp(String.raw`^(?:${CODE_CALLS})$`);
// A sops-encrypted value (ENC[AES256_GCM,data:...,iv:...,tag:...,type:str]): committed encrypted, the right practice
//. Read to the end of its line, since it may run past any value cap. Its data holds no space or quote, so it
// can't run past a comment or a closing quote into a ].
const SOPS_VALUE = /^ENC\[AES256_GCM,data:[^\]\s"']*\][ \t]*(?:#[^\n]*)?\r?$/;
// A quoted one is the whole quoted value. What may follow its closing quote depends on the file's format
//; anything else is part of the value: the shell joins "x",tail in .env, and .properties reads , } ] # and ; as
// value text.
const SOPS_QUOTED = /^ENC\[AES256_GCM,data:[^\]\s"']*\]/;
const SOPS_AFTER = {
  json: /^[ \t]*(?:[,}\]][^\n]*)?\r?$/,             // , } or ] of the object or array
  flow: /^[ \t]*(?:[,}\]][^\n]*|[ \t]#[^\n]*)?\r?$/,  // a YAML or TOML flow map or sequence, or a comment
  hash: /^(?:[ \t]*|[ \t]+#[^\n]*)\r?$/,              // YAML, TOML and .env: a comment after a space
  ini: /^(?:[ \t]*|[ \t]+[;#][^\n]*)\r?$/,            // INI: a ; or # comment after a space
  plain: /^[ \t]*\r?$/,                              // .properties, and any other file: trailing whitespace only
};
const ENV_NAME = /(?:^|\.)env(?:\.|$)/i;
// The form of SOPS_AFTER for the file, given the line before the opening quote (a { or [ there opens a flow collection).
const sopsAfter = (path, before) => {
  if (typeof path !== "string") return SOPS_AFTER.plain;
  if (JSON_FILE.test(path)) return SOPS_AFTER.json;
  if (YAML_OR_TOML_FILE.test(path)) return /[{[]/.test(before) ? SOPS_AFTER.flow : SOPS_AFTER.hash;
  if (PROPERTIES_FILE.test(path)) return SOPS_AFTER.plain;
  if (INI_FILE.test(path)) return SOPS_AFTER.ini;
  return ENV_NAME.test(path) ? SOPS_AFTER.hash : SOPS_AFTER.plain;
};
const isSops = (ctx) => {
  if (typeof ctx.text !== "string") return false;
  const end = ctx.text.indexOf("\n", ctx.index);
  const rest = ctx.text.slice(ctx.index, end < 0 ? undefined : end);
  if (SOPS_VALUE.test(rest)) return true;
  const quote = ctx.text[ctx.index - 1];
  const m = (quote === '"' || quote === "'") ? SOPS_QUOTED.exec(rest) : null;
  if (m === null || rest[m[0].length] !== quote) return false;
  const before = ctx.text.slice(ctx.text.lastIndexOf("\n", ctx.index - 1) + 1, ctx.index - 1);
  return sopsAfter(ctx.path, before).test(rest.slice(m[0].length + 1));
};

/* key-anchored passwords and service-role keys in config files, and passwords in the
 * userinfo of other URLs. These rules fingerprint the location (rule, path and line), never the value (location). */

// Template suffixes after a config extension, any number of them: app.yml.example, app.yml.local.example, app.yml.j2.
const TEMPLATE_SUFFIX = String.raw`(?:\.(?:example|sample|template|tmpl|dist|default|local|j2|jinja2?))*`;
// Config files by name: yml, yaml, properties, json, toml, ini, cfg, conf and cnf (MySQL option files), also with
// template suffixes, and env-named files (.env, production.env, env.local.example, prod.env.local).
const CONFIG_FILE = new RegExp(String.raw`(?:\.(?:ya?ml|properties|json|toml|ini|cfg|conf|cnf)${TEMPLATE_SUFFIX}$|(?:^|\.)env(?:\.|$))`, "i");
// Files where a value may start with , ; or #: .properties, env-named and ini-family files (.ini, .cfg, .cnf),
// none of which starts a comment there. Not YAML or TOML, where # starts one and , or ; can't start a plain value.
const LEADING_PUNCT_FILE = new RegExp(String.raw`\.(?:properties|ini|cfg|cnf)${TEMPLATE_SUFFIX}$|(?:^|\.)env(?:\.|$)`, "i");
// INI-family and .properties files, with template suffixes (what may follow a quoted sops value).
const INI_FILE = new RegExp(String.raw`\.(?:ini|cfg|cnf|conf)${TEMPLATE_SUFFIX}$`, "i");
const PROPERTIES_FILE = new RegExp(String.raw`\.properties${TEMPLATE_SUFFIX}$`, "i");
// Spring's own files: .properties, and application*.yml and bootstrap*.yml (also with template suffixes). Spring reads
// ${A:?x} there as the default ?x, never expands a bare $A, and a ${name} may hold a hyphen.
const SPRING_FILE = new RegExp(String.raw`\.properties${TEMPLATE_SUFFIX}$|(?:^|\/)(?:application|bootstrap)(?:[-.][\w.-]*)?` +
  String.raw`\.ya?ml${TEMPLATE_SUFFIX}$`, "i");
// Two or more plain references side by side (${A}${B}, $A$B): a reference, not a literal. In Spring's own
// files only the ${A} form is one (mail.password=$ZR7P$Q is a literal there).
const PLAIN_REFS = /^(?:\$\{[A-Za-z_][\w.-]{0,100}\}|\$[A-Z_][A-Z0-9_]{0,100}){2,8}$/;
const BRACED_REFS = /^(?:\$\{[A-Za-z_][\w.-]{0,100}\}){2,8}$/;
// A file whose own syntax may be a format string (.template, .tmpl): only there is a whole {name} a slot.
const FORMAT_TEMPLATE = /\.(?:template|tmpl)$/i;
const BRACE_SLOT = /^\{[A-Za-z_][A-Za-z0-9_.]*\}$/;
// In a connection string {0} to {9} are slots (string.Format), and a {name} is a slot only for a
// placeholder-like name: its last segment pass, passwd, pwd, password or secret ({password}, {dbPassword}).
// Any other {name} is the value.
const SLOT_NAME = /^(?:pass|passwd|pwd|password|secret)$/;
/* A variable reference or slot (isVariableReference), except a whole {name} in a config file that is not a template:
 * no config syntax reads {name} as a slot, so there it is the value. path undefined, or slots (an ADO.NET
 * connection string, which .NET code fills with string.Format): as isVariableReference. */
const isReference = (v, path, slots = false) => (slots && /^\{[0-9]\}$/.test(v)) ||
  (isVariableReference(v) && !(path !== undefined && BRACE_SLOT.test(v) &&
  (slots ? !SLOT_NAME.test(lastKeySegment(v.slice(1, -1))) : CONFIG_FILE.test(path) && !FORMAT_TEMPLATE.test(path)))) ||
  (path !== undefined && (SPRING_FILE.test(path) ? BRACED_REFS : PLAIN_REFS).test(v));
// Files that hold ADO.NET or SQL Server connection strings: the config files above plus .config (web.config).
const CONNECTION_FILE = new RegExp(String.raw`${CONFIG_FILE.source}|\.config$`, "i");
/* A translation file: its password keys hold labels, not passwords. It sits in a translation folder (lang, langs,
 * i18n, l10n, locale, locales, translations) right above it and its name is a locale code (de.yml, pt-BR.json,
 * messages_fr.properties, messages_pt_BR.properties), or it sits in a locale-code folder right under one
 * (locales/fr/common.json). A folder further up does not count (lang/java/.../application-it.yml). A
 * translation folder alone is not enough (config/lang/db.yml, lang/java/.../application.yml), nor a locale-code name
 * alone (deploy/en-US.yml). Locale codes are ISO 639-1. */
const ISO_639_1 = new Set(("aa ab ae af ak am an ar as av ay az ba be bg bh bi bm bn bo br bs ca ce ch co cr cs cu cv cy " +
  "da de dv dz ee el en eo es et eu fa ff fi fj fo fr fy ga gd gl gn gu gv ha he hi ho hr ht hu hy hz ia id ie ig ii ik " +
  "io is it iu ja jv ka kg ki kj kk kl km kn ko kr ks ku kv kw ky la lb lg li ln lo lt lu lv mg mh mi mk ml mn mr ms mt " +
  "my na nb nd ne ng nl nn no nr nv ny oc oj om or os pa pi pl ps pt qu rm rn ro ru rw sa sc sd se sg si sk sl sm sn so " +
  "sq sr ss st su sv sw ta te tg th ti tk tl tn to tr ts tt tw ty ug uk ur uz ve vi vo wa wo xh yi yo za zh zu").split(" "));
const LOCALE_DIRS = new Set(["lang", "langs", "i18n", "l10n", "locale", "locales", "translation", "translations"]);
const LOCALE_FILE = /\.(?:ya?ml|json|properties)$/i;
// A Spring message bundle, wherever it sits: messages.properties, messages_de.properties, messages_pt_BR.properties.
const SPRING_MESSAGES = /^messages(?:_[a-z]{2,3}(?:_[A-Z]{2})?)?\.properties$/;
const REGION = /^(?:[A-Z]{2}|[A-Z][a-z]{3}|[0-9]{3})$/;
// A name stem (or folder) ending in a locale code: fr, pt-BR, messages_fr, messages_pt_BR, zh-Hans.
const isLocaleName = (stem) => {
  const parts = stem.split(/[._-]/);
  const last = parts[parts.length - 1], before = parts[parts.length - 2];
  return ISO_639_1.has(last) || (REGION.test(last) && before !== undefined && ISO_639_1.has(before));
};
function isTranslationFile(path) {
  const segs = String(path).split("/");
  const name = segs.pop();
  if (SPRING_MESSAGES.test(name)) return true;
  if (!LOCALE_FILE.test(name)) return false;
  const stem = name.replace(LOCALE_FILE, "");
  const inDir = (i) => i >= 0 && LOCALE_DIRS.has(segs[i].toLowerCase());
  if (isLocaleName(stem) && inDir(segs.length - 1)) return true;
  return segs.length >= 2 && isLocaleName(segs[segs.length - 1]) && inDir(segs.length - 2);
}
// A prod or production part anywhere in the path (application-prod.yml, config/production/app.yml).
const PROD_PATH = /(?:^|[/._-])(?:prod|production)(?=[/._-]|$)/i;
// The last segment of a key, split on . _ - and camel case: password, passwd, pwd, pass or passphrase.
const PASSWORD_SEGMENT = new Set(["password", "passwd", "pwd", "pass", "passphrase"]);
const lastKeySegment = (key) => key.replace(/([a-z0-9])([A-Z])/g, "$1.$2").split(/[._-]/).pop().toLowerCase();
// A key that names a password: its last segment, or an OAuth client secret or Spring's jwt.secret. JWT_SECRET
// and its kin stay with generic-app-secret.
const passwordKey = (key) => PASSWORD_SEGMENT.has(lastKeySegment(key)) ||
  /client[_.-]?secret$|(?:^|[._-])jwt\.secret$/i.test(key);
// Placeholder words for a key-anchored password (compared whole, any case).
const CONFIG_PLACEHOLDERS = new Set([...PLACEHOLDER_PASSWORDS, "passwd", "pwd", "change_me", "changeit", "xxx", "xxxx",
  "todo", "tbd", "null", "none", "nil", "~", "undefined",
  // YAML booleans: pass: true is a flag, not a secret.
  "true", "false", "yes", "no", "on", "off"]);
// Well-known local defaults, skipped only on a loopback-only file (configLocalOnly).
const CONFIG_LOCAL_DEFAULTS = new Set([...LOCAL_DEFAULT_PASSWORDS, "test", "dev", "sa", "secret", "pass", "user"]);
/* One level of Spring or shell interpolation: ${a.b:default}, ${X:-default}, ${X-default}, and the required forms
 * ${X:?message} and ${X?message}. The :?, bare - and ? forms are shell only, so their name is an upper-case shell
 * name: a Spring name may hold a hyphen (${my-app.pw} is a reference, not my with a default), and Spring has no
 * required form (${a.b:?lit} is the default ?lit). Groups: 2 is :?, 4 is :- or :, 6 is - or ?, 7 the rest. */
const CONFIG_INTERP = /^\$\{(?:([A-Z_][A-Z0-9_]{0,100})(:\?)|([A-Za-z_][\w.-]{0,100})(:-|:)|([A-Z_][A-Z0-9_]{0,100})(-|\?))([\s\S]*)\}$/;
// The same where the shell reads it, every file but Spring's own: a shell name may be lower case there
// (${smtp_pw-lit}).
const SHELL_INTERP = /^\$\{(?:([A-Za-z_][A-Za-z0-9_]{0,100})(:\?)|([A-Za-z_][\w.-]{0,100})(:-|:)|([A-Za-z_][A-Za-z0-9_]{0,100})(-|\?))([\s\S]*)\}$/;
// Levels unwrapped before a value is judged as a finding outright (the cap must not fail open).
const INTERP_LEVELS = 8;
const bracesBalanced = (s) => {
  let depth = 0;
  for (const c of s) if (c === "{") depth++; else if (c === "}" && --depth < 0) return false;
  return depth === 0;
};
/* A value unwrapped to its innermost default (${A:${B:lit}} is lit). interp says it was interpolation at all;
 * required says a level is a required-variable form, which names no value. ${A}${B} is not one interpolation.
 * capped says more than INTERP_LEVELS levels: the caller judges that as a finding. In Spring's own files Spring has no
 * required form, so ${A:?lit} is the default ?lit. */
function unwrapInterp(value, path = "") {
  const spring = SPRING_FILE.test(path);
  const forms = spring ? CONFIG_INTERP : SHELL_INTERP;
  let v = value, interp = false, m;
  for (let i = 0; (m = forms.exec(v)) !== null && bracesBalanced(m[7]); i++) {
    if (i === INTERP_LEVELS) return { interp: true, required: false, capped: true, value: v };
    if (m[2] !== undefined && spring) {
      interp = true;
      v = `?${m[7]}`;
      continue;
    }
    if (m[2] !== undefined || m[6] === "?") return { interp: true, required: true, capped: false, value: "" };
    interp = true;
    v = m[7];
  }
  return { interp, required: false, capped: false, value: v };
}
/* A whole YAML flow collection: it opens with { or [ and its matching bracket closes it at its very end
 * ({ min: 8 }, [a, b]). {noop}pw, {pw and {{ vault_pw }}x are not. */
function isFlowCollection(v) {
  if (!/^[{[]/.test(v)) return false;
  const open = [];
  for (let i = 0; i < v.length; i++) {
    const c = v[i];
    if (c === "{" || c === "[") open.push(c === "{" ? "}" : "]");
    else if (c === "}" || c === "]") {
      if (open.pop() !== c) return false;
      if (open.length === 0) return i === v.length - 1;
    }
  }
  return false;
}
// YAML files, with the same template suffixes as CONFIG_FILE. Only there does a bare { or [ open a collection.
const YAML_FILE = new RegExp(String.raw`\.ya?ml${TEMPLATE_SUFFIX}$`, "i");
// A plain YAML number (8, -1.5, 1e3, 0x1F, 0o17, .inf, .nan): a setting, not a password.
const YAML_NUMBER = /^(?:[-+]?(?:\d[\d_]*(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?|0x[0-9A-Fa-f]+|0o[0-7]+|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$/;
/* The scalars of a whole YAML flow collection that stand as values: sequence items, map values, and a map entry with
 * no value ({pw}). A key followed by : is structure. Quoted scalars come back with quoted true. An unclosed quote
 * gives null: the caller judges that as a finding. A ${...} or {{...}} is one scalar, whatever its braces. */
function flowValues(v) {
  const out = [];
  let i = 0;
  while (i < v.length) {
    const c = v[i];
    const slot = interpEnd(v, i);
    if (slot > i) {
      out.push({ text: v.slice(i, slot), quoted: false });
      i = slot;
      continue;
    }
    if (/[{}[\],\s]/.test(c)) { i++; continue; }
    if (c === ":") { i++; continue; }
    let text, quoted = false;
    if (c === '"' || c === "'") {
      const end = v.indexOf(c, i + 1);
      if (end < 0) return null;
      text = v.slice(i + 1, end);
      quoted = true;
      i = end + 1;
    } else {
      let j = i;
      // A plain scalar ends at a flow indicator, or at a : that is followed by a space or an indicator.
      while (j < v.length && !/[{}[\],]/.test(v[j]) && !(v[j] === ":" && /[\s{}[\],]/.test(v[j + 1] ?? " "))) {
        const end = interpEnd(v, j);
        j = end > j ? end : j + 1;
      }
      text = v.slice(i, j).trim();
      i = j;
    }
    let k = i;
    while (k < v.length && /[ \t]/.test(v[k])) k++;
    if (v[k] !== ":") out.push({ text, quoted });   // followed by : it is a key
  }
  return out;
}
/* The end of a ${...} or {{...}} starting at i (its braces balanced), or i when none starts there or it never
 * closes. */
function interpEnd(v, i) {
  const open = v.startsWith("${", i) ? 2 : v.startsWith("{{", i) ? 2 : 0;
  if (!open) return i;
  let depth = 0;
  for (let j = i + (open - 1); j < v.length; j++) {
    if (v[j] === "{") depth++;
    else if (v[j] === "}" && --depth === 0) {
      if (v.startsWith("{{", i)) return v[j + 1] === "}" ? j + 2 : i;
      return j + 1;
    }
  }
  return i;
}
// A YAML tag before a value (!!str, !vault): the value is what follows it.
const YAML_TAG = /^!{1,2}[\w!/.-]*[ \t]+/;
// A YAML tag or anchor, or both, before a value (&pw "lit", !!str lit, &pw !!str "lit"), or standing alone.
const YAML_PROPS_SOURCE = String.raw`(?:!{1,2}[\w!/.-]{0,100}|&[^\s,[\]{}"']{1,100})`;
const YAML_PROPS = new RegExp(String.raw`^(?:${YAML_PROPS_SOURCE}(?:[ \t]{1,40}|$)){1,2}`);
// YAML and TOML files, with template suffixes.
const YAML_OR_TOML_FILE = new RegExp(String.raw`\.(?:ya?ml|toml)${TEMPLATE_SUFFIX}$`, "i");
// JSON files, with template suffixes.
const JSON_FILE = new RegExp(String.raw`\.json${TEMPLATE_SUFFIX}$`, "i");

/* A local default is skipped only when the file names at least one host, every host it names is loopback, and its
 * path has no prod or production part. A file that names no host is not taken as local. */
const configLocalOnly = (hosts, path) => hosts.length > 0 && hosts.every(isLoopbackHost) && !PROD_PATH.test(path);

// The keys database-password-config owns. Its own host rule decides their local defaults (no host named is
// local); config-password adds only the prod-path tightening on them (see configPassword).
const DB_PASSWORD_KEY = /^(?:(?:POSTGRES|POSTGRESQL|PG|MYSQL|MYSQL_ROOT|MARIADB|MARIADB_ROOT|MONGO_INITDB_ROOT|DB|DATABASE)_PASSWORD|PGPASSWORD|spring\.datasource\.password)$/i;

/* A key-anchored password value is a finding unless it is empty, a reference or a placeholder. hosts() gives the
 * hosts for the local-default check, read only when needed. */
// A ${...} whose whole body is a lower-case dotted property path, with no : (${mail-server.password}): a property
// reference in every file, never the shell's mail with a default. A dotted shell default is no password. Upper
// case or _ makes it a shell name with a default: ${postgres_pw-Hunter2.x}.
const PROPERTY_PATH_REF = /^\$\{[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)+\}$/;
function configPasswordIsSecret(raw, hosts, path, { quoted = false, slots = false } = {}) {
  if (PROPERTY_PATH_REF.test(raw.replace(YAML_TAG, ""))) return false;
  const unwrapped = unwrapInterp(raw.replace(YAML_TAG, ""), path);
  if (unwrapped.required) return false;
  if (unwrapped.capped) return true;
  const v = unwrapped.value; // judged on its innermost default
  if (!v || isReference(v, path, slots) || isCodeValue(v, quoted)) return false;
  if (/^[|>][-+]?[0-9]?$/.test(v) || /^\*[\w-]+$/.test(v)) return false; // a YAML block scalar or alias
  // A multi-word placeholder reads as its words joined (change me, your password here).
  const lower = v.toLowerCase().replace(/\s+/g, "_");
  if (CONFIG_PLACEHOLDERS.has(lower) || isClearPlaceholder(lower)) return false;
  if (CONFIG_LOCAL_DEFAULTS.has(lower)) return !configLocalOnly(hosts(), path);
  return true;
}

// A password key at the start of its line (after indentation, "- ", "export " or a quote), then : or =.
const CONFIG_KEY = String.raw`^[ \t]{0,200}(?:-[ \t]{1,40}|export[ \t]{1,40})?["']?(?<key>[A-Za-z0-9_.-]{0,124}?(?:pass(?:wo?r?d)?|pwd|passphrase|client[_.-]?secret|jwt\.secret))["']?[ \t]{0,40}[:=][ \t]{0,40}`;
// The password-like key names every config-password form takes (with the passphrase and client and jwt secrets).
const PASSWORD_NAME = String.raw`[A-Za-z0-9_.-]{0,124}?(?:pass(?:wo?r?d)?|pwd|passphrase|client[_.-]?secret|jwt\.secret)`;
// Dockerfiles: Dockerfile, Dockerfile.prod, api.Dockerfile, Containerfile; not Dockerfile.md and the like.
const DOCKERFILE = /(?:^|\/)(?:Dockerfile|Containerfile)(?:\.(?!md$|txt$|rst$|adoc$)[\w-]+)?$|\.(?:dockerfile|containerfile)$/i;
// ENV or ARG, then any KEY=value pairs before the password key.
const DOCKER_KEY = String.raw`^[ \t]{0,40}(?:ENV|ARG)[ \t]{1,40}(?:[A-Za-z_][\w.-]{0,100}=(?:"[^"\r\n]{0,256}"|'[^'\r\n]{0,256}'|` +
  String.raw`[^\s"']{0,256})[ \t]{1,40}){0,20}?(?<key>${PASSWORD_NAME})=`;
// A continuation line of an ENV or ARG instruction: KEY=value pairs at its start, then the password key. Only
// lines `dockerContinued` lists count; the instruction is on an earlier line.
const DOCKER_CONTINUED_KEY = String.raw`^[ \t]{0,40}(?:[A-Za-z_][\w.-]{0,100}=(?:"[^"\r\n]{0,256}"|'[^'\r\n]{0,256}'|` +
  String.raw`[^\s"']{0,256})[ \t]{1,40}){0,20}?(?<key>${PASSWORD_NAME})=`;
/* The start offsets of the lines an ENV or ARG instruction continues onto: each line after one ending in \, while the
 * block goes on. A comment line inside the block is skipped, as Docker skips it. */
function dockerContinued(text) {
  const out = new Set();
  let block = false;
  let at = 0;
  for (const raw of text.split("\n")) {
    const line = raw.replace(/\r$/, "");
    const ends = /\\[ \t]*$/.test(line);
    if (block && /^[ \t]*#/.test(line)) {
      at += raw.length + 1;
      continue;
    }
    if (block) out.add(at);
    block = block ? ends : ends && /^[ \t]*(?:ENV|ARG)[ \t]/i.test(line);
    at += raw.length + 1;
  }
  return out;
}
const continuesDocker = (ctx) => ctx.memo("dockerContinued", dockerContinued)
  .has(ctx.text.lastIndexOf("\n", ctx.index - 1) + 1);
// The one-pair form: ENV KEY value, the value running to the end of its line.
const DOCKER_LEGACY_KEY = String.raw`^[ \t]{0,40}ENV[ \t]{1,40}(?<key>${PASSWORD_NAME})[ \t]{1,40}`;
// XML files, with template suffixes, and .config files (web.config).
const XML_FILE = new RegExp(String.raw`\.xml${TEMPLATE_SUFFIX}$|\.config$`, "i");
// An XML element named for a password (<password>, <db.password>, <smtpPassword>, <db:password>).
const XML_ELEMENT_KEY = String.raw`<(?<key>(?:[A-Za-z_][\w.-]{0,60}:)?${PASSWORD_NAME})(?:\s[^<>]{0,200})?>`;
// An element whose name or key attribute names a password (<property name="db.password" ...>, <add key="SmtpPassword" ...>).
const XML_NAMED_KEY = String.raw`<[A-Za-z_][\w.:-]{0,60}\s[^<>]{0,200}?(?<![\w.:-])(?:name|key)[ \t]{0,10}=[ \t]{0,10}` +
  String.raw`["'](?<key>${PASSWORD_NAME})["']`;
// A password attribute (<user password="..."/>, <Resource password="..."/>), up to its value's opening quote.
const XML_ATTRIBUTE_KEY = String.raw`<[A-Za-z_][\w.:-]{0,60}\s[^<>]{0,400}?(?<![\w.:-])(?<key>${PASSWORD_NAME})[ \t]{0,10}=[ \t]{0,10}`;
// An XML attribute value: it runs to the quote it opened with, since XML allows an unescaped > and the other quote
// inside it; < must be escaped, so it ends one.
const XML_VALUE = String.raw`(?<q>["'])(?<secret>(?:(?!\k<q>)[^\r\n<]){1,256})(?=\k<q>)`;
// A value attribute before the name or key attribute that names a password (<add value="..." key="SmtpPassword"/>,
// ). The whole form is the key source: the secret comes first.
const XML_VALUE_FIRST = String.raw`<[A-Za-z_][\w.:-]{0,60}\s[^<>]{0,200}?(?<![\w.:-])value[ \t]{0,10}=[ \t]{0,10}${XML_VALUE}` +
  String.raw`\k<q>[^<>]{0,200}?(?<![\w.:-])(?:name|key)[ \t]{0,10}=[ \t]{0,10}["'](?<key>${PASSWORD_NAME})["']`;
// After a password element's start tag, or a named element's: CDATA text, text alone on the next line, and Spring's
// nested <value> element.
const XML_CDATA = String.raw`\s{0,200}<!\[CDATA\[(?<secret>(?:(?!\]\]>)[^\r\n]){1,256})(?=\]\]>)`;
const XML_OWN_LINE = String.raw`[ \t]{0,200}\r?\n[ \t]{0,200}(?<secret>[^<\s][^<\r\n]{0,255}?)(?=[ \t]{0,200}\r?\n[ \t]{0,200}</)`;
const XML_NESTED_VALUE = String.raw`\s{0,200}<value(?:\s[^<>]{0,200})?>(?<secret>[^<\r\n]{1,256})(?=</value>)`;
// A YAML key named secret alone: judged on its full nested path (jwt: secret:, oauth: client: secret:).
const YAML_SECRET_KEY = String.raw`^[ \t]{0,200}(?:-[ \t]{1,40})?["']?(?<key>secret)["']?[ \t]{0,40}:[ \t]{0,40}`;
/* Each YAML mapping key's dotted path by its line's start offset (jwt.secret, oauth.client.secret): the keys of the
 * lines above it with less indentation. A list item's key counts from after its "- ". Comments, blank lines and
 * anything that is not a key line are skipped. */
function yamlKeyPaths(text) {
  const out = new Map();
  const stack = [];
  let at = 0;
  for (const raw of text.split("\n")) {
    const m = /^([ \t]*(?:-[ \t]+)?)["']?([A-Za-z0-9_.-]{1,124})["']?[ \t]*:(?:[ \t]|$)/.exec(raw.replace(/\r$/, ""));
    if (m) {
      const indent = m[1].length;
      while (stack.length && stack[stack.length - 1].indent >= indent) stack.pop();
      stack.push({ indent, key: m[2] });
      out.set(at, stack.map((k) => k.key).join("."));
    }
    at += raw.length + 1;
  }
  return out;
}
const yamlKeyPath = (ctx) => ctx.memo("yamlKeyPaths", yamlKeyPaths).get(ctx.text.lastIndexOf("\n", ctx.index - 1) + 1);
// A quoted JSON key after { or , on its line (one-line JSON), then :.
const JSON_KEY = String.raw`[{,][ \t]{0,40}"(?<key>[A-Za-z0-9_.-]{0,124}?(?:pass(?:wo?r?d)?|pwd|passphrase|client[_.-]?secret|jwt\.secret))"[ \t]{0,40}:[ \t]{0,40}`;
/* A YAML flow map holds a literal when any scalar standing as a value in it is a password by the same test:
 * {primary: lit}, {lit}, {a: [lit]}. Plain numbers are settings ({ min: 8 }). */
function flowHoldsLiteral(v, hosts, path) {
  const values = flowValues(v);
  if (values === null) return true;
  return values.some(({ text, quoted }) => !(!quoted && YAML_NUMBER.test(text)) &&
    configPasswordIsSecret(text, hosts, path, { quoted }));
}

/* bare: a bare value; overCap: a bare value longer than the 256-character cap, a finding on any password key;
 * flow: a YAML flow map holding quotes, judged on YAML paths only. Otherwise the value was quoted. keySource and
 * pathContext: the one-line JSON, Dockerfile and XML forms. ownDbKeys: a form database-password-config never matches
 * (ENV KEY value, XML), so this rule judges its keys too. */
const configPassword = (valueSource, { bare = false, overCap = false, flow = false, keySource = CONFIG_KEY,
  pathContext = CONFIG_FILE, ownDbKeys = false, continued = false, nested = false } = {}) => Object.freeze({
  rule_id: "config-password",
  regex: new RegExp(keySource + valueSource, "gim"),
  pathContext,
  fileContext: /pass|pwd|secret/i,
  fallback: true,
  location: true,
  inspectorOnly: true,
  validate(secret, ctx) {
    // An XML namespace prefix (db:password) names nothing; a nested YAML secret is named by its path.
    const key = nested ? yamlKeyPath(ctx) ?? "" : ctx.groups.key.replace(/^[^:]*:/, "");
    if (isTranslationFile(ctx.path) || isSops(ctx)) return false;
    if (continued && !continuesDocker(ctx)) return false;
    if (overCap) return DB_PASSWORD_KEY.test(key) || passwordKey(key);
    const yaml = YAML_FILE.test(ctx.path);
    if (flow && !yaml) return false;
    // In YAML a bare value is judged after its tag or anchor; one alone (password: &pw) is no value. A bare
    // value may hold a quote, but one that starts with a quote after its tag or anchor is the quoted form's.
    if (bare && yaml) {
      secret = secret.replace(YAML_PROPS, "");
      if (!secret || /^["']/.test(secret)) return false;
    }
    const hosts = () => ctx.memo("dbHosts", fileDbHosts);
    // A bare value that is a whole YAML flow map or sequence is structure, not a value, unless it holds a
    // literal (a map or a sequence). YAML only: elsewhere a leading { or [ is the password's first
    // character ({noop}pw in Spring properties).
    if (bare && yaml && isFlowCollection(secret)) {
      // {{ vault_pw }} is a slot; a sequence is judged by its items ([YOUR-PASSWORD] holds a placeholder)
      if (secret.startsWith("{") && isReference(secret, ctx.path)) return false;
      return passwordKey(key) && flowHoldsLiteral(secret, hosts, ctx.path);
    }
    // On a key database-password-config owns, that rule reports every other literal; this one adds a local default
    // in a file whose path names prod or production, wherever its hosts are. That rule reads ${VAR:default} as a
    // reference, so a default there is judged here, with that rule's own host logic.
    if (DB_PASSWORD_KEY.test(key) && !ownDbKeys) {
      if (PROPERTY_PATH_REF.test(secret)) return false;
      const { interp, required, capped, value } = unwrapInterp(secret, ctx.path);
      if (required) return false;
      if (capped) return true;
      if (interp && (!value || isReference(value, ctx.path) || isCodeValue(value, !bare))) return false;
      if (interp && passwordIsSecret(value, hosts(), ctx.path)) return true;
      return PROD_PATH.test(ctx.path) && CONFIG_LOCAL_DEFAULTS.has(value.toLowerCase());
    }
    return (passwordKey(key) || DB_PASSWORD_KEY.test(key)) &&
      configPasswordIsSecret(secret, hosts, ctx.path, { quoted: !bare });
  },
});

/* The server of an ADO.NET or SQL Server connection string on the line: Server=, Data Source=, Address= or Addr=,
 * without tcp:, a port (,1433) or an instance (\SQLEXPRESS). (local), (localdb) and "." are this machine. */
function connectionHosts(line) {
  const out = [];
  const re = /(?:^|[;"'\s])(?:server|data[ \t]+source|host|address|addr|network[ \t]+address)[ \t]*=[ \t]*([^;"']*)/gi;
  let m;
  while ((m = re.exec(line)) !== null) {
    const h = m[1].trim().replace(/^tcp:/i, "").split(/[,\\]/)[0].trim().toLowerCase();
    out.push(h === "." || h === "(local)" || h.startsWith("(localdb)") ? "localhost" : h);
  }
  return out;
}

// A service-role key name: *SERVICE_ROLE_KEY, SERVICE_ROLE, SUPABASE_SERVICE_KEY, serviceRoleKey, any case.
const SERVICE_ROLE_NAMES = String.raw`(?:[A-Za-z0-9]{1,40}[_-]?)?service[_-]?role(?:[_-]?key)?|supabase[_-]?service[_-]?key`;
/* A JWT whose payload decodes and names a role other than service_role (an anon key), or the Supabase CLI's demo
 * issuer: public by design. */
const publicJwt = (v) => {
  const parts = v.split(".");
  if (parts.length !== 3 || !v.startsWith("eyJ")) return false;
  const p = decodeJwtPart(parts[1]);
  return !!p && typeof p === "object" && (typeof p.role === "string" && p.role !== "service_role" || isDemoKey(v, p));
};

// Schemes the five database URL rules cover (with jdbc: and +driver forms); url-userinfo-password skips them.
const DB_URL_SCHEMES = /^(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?)(?:\+[A-Za-z0-9_]+)?$/i;

/* Whether a name read as the Twilio SID argument names a SID or an account by a whole word (T29-P3-C896 low 1): words
 * split at non-letters and camelCase humps, and one is sid, account or accountsid, twilio possibly leading
 * (TWILIO_ACCOUNT_SID, accountSid, $sid, TWILIOACCOUNTSID). A name that only holds the letters (insideDigest,
 * accountsCacheKey) is not one. The word may end in digits (TWILIO_SID2, a second account; T29-P3-C902 low 1). */
const namesSid = (name) => name.replace(/([a-z0-9])([A-Z])/g, "$1 $2").split(/[^A-Za-z0-9]+/)
  .some((w) => /^(?:twilio)?(?:account(?:sid)?|sid)\d*$/i.test(w));

/* T29 FP2 slice 2 (T29-P1-C707): passwords hardcoded in source code (source-password). config-password reads config
 * file types only, so new Pool({ password: "..." }) in a .ts, or psycopg2.connect(password="...") in a .py, passed.
 * The rule runs on source files only, and the key form needs a connection within six lines either way: a host,
 * server, port or database key, or a known client call. That keeps form defaults, labels and messages out. */
const SOURCE_CODE_FILE = /\.(?:[cm]?[jt]sx?|py|rb|go|java|kt|php|cs|rs|swift|scala|exs?)$/i;
const SOURCE_PASSWORD_HINT = /pass|pwd|getConnection|Sequelize/i;
const CONN_KEY = /(?<![A-Za-z0-9_])["']?(?:host|hostname|server|data[ _]?source|port|database|dbname|db_name|dialect|connection[_-]?string)["']?[ \t]{0,40}[:=]/i;
const CONN_CALL = /(?<![A-Za-z0-9_])(?:Pool|Client|createPool|createConnection|createClient|connect|create_engine|Sequelize|DataSource|knex|MongoClient|createTransport|getConnection|SMTP|SMTP_SSL)[ \t]{0,40}\(/;
const SOURCE_HOST = /(?<![A-Za-z0-9_])["']?(?:host|hostname|server)["']?[ \t]{0,40}[:=][ \t]{0,40}["'`]([^"'`\s]{1,256})["'`]/gi;
const sourceWindow = (ctx) => `${lastLines(ctx.before, 6)}${ctx.line}\n${firstLines(ctx.after, 6)}`;
// The literal hosts around the password; none known is null (a local default is then taken as local).
const sourceHosts = (around) => {
  const out = [];
  for (const m of around.matchAll(SOURCE_HOST)) out.push(m[1]);
  return out.length ? out : null;
};
// A value is a password unless it holds whitespace (a label or a message), a ${...} (a template that reads one), is an
// upper-case name, or
// passwordIsSecret says it is a reference, a placeholder or a local default on loopback.
const sourcePasswordIsSecret = (secret, ctx, hosts) => !/\s/.test(secret) && !secret.includes("${") &&
  !/^[A-Z][A-Z0-9_]*$/.test(secret) && // an environment variable's name (password: "PGPASSWORD"), as service-role's rule reads it
  passwordIsSecret(secret, hosts, ctx.path);

export const DEFAULT_SECRET_PATTERNS = Object.freeze([
  Object.freeze({
    // Glued to lowercase letters is still a match (idAKIA...); glued to uppercase or digits is part of a longer token.
    rule_id: "aws-access-key-id",
    regex: /(?<![A-Z0-9])(?<secret>(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})(?![A-Z0-9])/g,
    placeholders: true,
  }),
  Object.freeze({
    rule_id: "aws-secret-access-key",
    regex: contextValue(AWS_SECRET_NAMES, AWS_SECRET_VALUE, "gi"),
    fileContext: AWS_HINT,
    placeholders: true,
  }),
  Object.freeze({
    rule_id: "aws-secret-access-key", regex: nameValue(AWS_SECRET_NAMES, AWS_SECRET_VALUE), fileContext: AWS_HINT,
    placeholders: true,
  }),
  Object.freeze({
    rule_id: "aws-secret-access-key",
    regex: TF_SECRET,
    fileContext: /secret_key/,
    validate: (secret, { before, after }) => terraformAws(before, after),
    placeholders: true,
  }),
  Object.freeze({
    rule_id: "stripe-secret-key",
    regex: /(?<![A-Za-z0-9_])(?<secret>(?:sk|rk)_live_[A-Za-z0-9]{24,247})(?![A-Za-z0-9_])/g,
    placeholders: true,
  }),
  Object.freeze({
    rule_id: "stripe-webhook-secret",
    regex: /(?<![A-Za-z0-9_])(?<secret>whsec_[A-Za-z0-9+/=]{24,128})(?![A-Za-z0-9+/=])/g,
    placeholders: true,
  }),
  Object.freeze({
    rule_id: "rails-secret-key-base",
    regex: contextValue("secret_key_base", String.raw`[0-9a-fA-F]{64,256}(?![0-9A-Za-z])`, "gi"),
    fileContext: /secret_key_base/i,
    placeholders: true,
  }),
  Object.freeze({
    // Django's SECRET_KEY: 40 to 80 characters from Django's own alphabet (lower case, digits and !@#$%^&*(-_=+)),
    // optionally after django-insecure-, quoted (settings.py) or bare (.env).
    rule_id: "django-secret-key",
    fileContext: /SECRET_KEY/,
    regex: /(?<![A-Za-z0-9])(?:DJANGO_)?SECRET_KEY[ \t]{0,40}[:=][ \t]{0,40}(?<q>["']?)(?<secret>(?:django-insecure-)?[a-z0-9!@#$%^&*(\-_=+)]{40,80})(?![a-z0-9!@#$%^&*(\-_=+)])(?=\k<q>)/g,
    validate: (secret) => /[a-z]/.test(secret) && /[0-9]/.test(secret) && !isClearPlaceholder(secret) &&
      !isVariableReference(secret),
  }),
  Object.freeze({
    // Database password settings with a literal value. A well-known local default (POSTGRES_PASSWORD: postgres) is
    // skipped only when every host the file names is loopback (or it names none).
    rule_id: "database-password-config",
    regex: contextValue(String.raw`(?:POSTGRES|POSTGRESQL|PG|MYSQL|MYSQL_ROOT|MARIADB|MARIADB_ROOT|MONGO_INITDB_ROOT|DB|` +
      String.raw`DATABASE)_PASSWORD(?![A-Za-z0-9_])|PGPASSWORD(?![A-Za-z0-9_])|spring\.datasource\.password`,
      String.raw`(?:[^\s"'#,;]|[#,;](?=[^\s"'#,;]))[^\s"'#,;]{0,255}`, "gi"),
    fileContext: /password/i,
    // A value may start with , ; or # only where that is no comment. A quoted value is a string, so a dotted name in
    // quotes is a password ("config.db.hunter2", T29 A1 CH-C16-8); a whole known call is code either way.
    validate: (secret, ctx) => (!/^[#,;]/.test(secret) || LEADING_PUNCT_FILE.test(ctx.path)) &&
      !isCodeValue(secret, /["']/.test(ctx.text?.[ctx.index - 1] ?? "")) && !CODE_CALL_VALUE.test(secret) &&
      !isSops(ctx) &&
      passwordIsSecret(secret, ctx.memo("dbHosts", fileDbHosts), ctx.path),
  }),
  Object.freeze({
    rule_id: "github-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>gh[pousr]_[A-Za-z0-9]{36,251}|github_pat_[A-Za-z0-9_]{80,244})(?![A-Za-z0-9_])/g,
    placeholders: true,
  }),
  Object.freeze({
    // The header alone is not enough: a base64 body line must follow, so documentation that shows only the header
    // (or "...") is not a finding, and the fingerprint covers the key body rather than a header every key shares.
    rule_id: "pem-private-key",
    regex: PEM,
    normalize: normalizePem,
    ending: pemEnding,
  }),
  Object.freeze({
    // A JWT whose payload says role service_role (Supabase's service role key). The anon key has role anon and is
    // public by design, so it is not a finding; nor is a demo service-role key (isDemoKey).
    rule_id: "supabase-service-role-jwt",
    regex: /(?<![A-Za-z0-9_-])(?<secret>eyJ[A-Za-z0-9_-]{10,500}\.eyJ[A-Za-z0-9_-]{20,2000}\.[A-Za-z0-9_-]{20,500})(?![A-Za-z0-9_-])/g,
    validate(secret) {
      const [header, payload] = secret.split(".");
      // Cheap checks first: most JWT-shaped strings are not service role keys, and JSON.parse failures are slow.
      if (!Buffer.from(payload, "base64url").toString("latin1").includes("service_role")) return false;
      const h = decodeJwtPart(header), p = decodeJwtPart(payload);
      return !!h && typeof h === "object" && !!p && typeof p === "object" && p.role === "service_role" &&
        !isDemoKey(secret, p);
    },
  }),
  Object.freeze({
    rule_id: "supabase-secret-key",
    regex: /(?<![A-Za-z0-9_])(?<secret>sb_secret_[A-Za-z0-9_-]{20,200})(?![A-Za-z0-9_-])/g,
    placeholders: true,
  }),
  Object.freeze({
    // The project's JWT signing secret, recognised by its variable name. The self-host default
    // (its value is in rules/supabase_demo_secrets.json) is a finding on purpose: using it anywhere real is a risk.
    rule_id: "supabase-jwt-secret",
    regex: contextValue("SUPABASE_JWT_SECRET|supabase_jwt_secret", String.raw`[^\s"'#]{16,512}`),
    fileContext: /supabase_jwt_secret/i,
    validate: (secret) => !isVariableReference(secret) && !isClearPlaceholder(secret),
  }),
  // Database URLs with a password. Only whole variable references, exact placeholder words and a well-known local
  // default on a loopback host are skipped; a password starting with $ or % (URL-encoded) is a finding.
  // A postgres URL naming a remote host has its own rule (isRemoteHost, T29-P1-C677), which core reads as reliable.
  ...urlPassword("postgres-url-password", "postgres(?:ql)?", "postgres-url-remote-password"),
  ...urlPassword("mysql-url-password", "mysql|mariadb"),
  ...urlPassword("mongodb-url-password", "mongodb"),
  ...urlPassword("redis-url-password", "rediss?"),
  ...urlPassword("amqp-url-password", "amqps?"),
  Object.freeze({
    rule_id: "postgres-keyword-password",
    regex: new RegExp(String.raw`(?<![A-Za-z0-9_])(?:${LIBPQ_KEYS})=[^\s]{0,256}(?:[ \t]+[a-z_]{1,32}=[^\s]{0,256}){0,8}?` +
      String.raw`[ \t]+password=(?<secret>[^\s'"]{1,256})`, "g"),
    fileContext: /password=/,
    validate: (secret, { line }) => passwordIsSecret(secret, libpqHosts(line)),
  }),
  Object.freeze({
    rule_id: "postgres-keyword-password",
    regex: new RegExp(String.raw`(?<![A-Za-z0-9_])password=(?<secret>[^\s'"]{1,256})` +
      String.raw`(?=(?:[ \t]+[a-z_]{1,32}=[^\s]{0,256}){0,8}?[ \t]+(?:host|hostaddr|dbname)=)`, "g"),
    fileContext: /password=/,
    validate: (secret, { line }) => passwordIsSecret(secret, libpqHosts(line)),
  }),
  Object.freeze({
    rule_id: "openai-api-key",
    regex: /(?<![A-Za-z0-9_-])(?<secret>sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,300}|sk-[A-Za-z0-9]{48})(?![A-Za-z0-9_-])/g,
    placeholders: true,
  }),
  Object.freeze({
    // GitLab personal, project and group access tokens: glpat- and 20 characters (newer ones are longer).
    rule_id: "gitlab-token",
    regex: /(?<![A-Za-z0-9_-])(?<secret>glpat-[A-Za-z0-9_-]{20,64})(?![A-Za-z0-9_-])/g,
    placeholders: true,
  }),
  Object.freeze({
    // Hugging Face user access tokens (hf_) and legacy org tokens (api_org_): 34 letters (T29 RS14, C1030).
    rule_id: "huggingface-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>(?:hf|api_org)_[A-Za-z]{34})(?![A-Za-z0-9_])/g,
    placeholders: true,
  }),
  Object.freeze({
    // npm granular and classic access tokens: npm_ and 36 letters or digits (T29 RS14, C1030).
    rule_id: "npm-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>npm_[A-Za-z0-9]{36})(?![A-Za-z0-9_])/g,
    placeholders: true,
  }),
  Object.freeze({
    // Sentry auth tokens: a user token (sntryu_ and 64 hex) or an org token (sntrys_, a base64 JSON payload, _ and a
    // 43-character secret). A DSN is public and not matched (T29 RS14, C1030).
    rule_id: "sentry-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>sntryu_[0-9a-f]{64}|sntrys_eyJ[A-Za-z0-9+/]{20,400}={0,2}_[A-Za-z0-9+/]{43})(?![A-Za-z0-9_+/=])/g,
    placeholders: true,
  }),
  Object.freeze({
    // An Azure connection string's key: a storage AccountKey (64 bytes, 88 base64 characters) or a Service Bus, Event
    // Hubs or IoT Hub SharedAccessKey (32 bytes, 44). Connection string keys are case-insensitive. Azurite's published
    // development key is not a secret (T29 RS14, C1030).
    rule_id: "azure-connection-key",
    regex: /(?<![A-Za-z0-9])AccountKey=(?<secret>[A-Za-z0-9+/]{86}==)(?![A-Za-z0-9+/=])/gi,
    placeholders: true,
    validate: (secret) => secret !== AZURITE_PUBLISHED,
  }),
  Object.freeze({
    rule_id: "azure-connection-key",
    regex: /(?<![A-Za-z0-9])SharedAccessKey=(?<secret>[A-Za-z0-9+/]{43}=)(?![A-Za-z0-9+/=])/gi,
    placeholders: true,
  }),
  // T29 RS14 slice 2 (C1030): context-keyed provider keys. The value alone (32 hex, a UUID, 64 characters) is not
  // unambiguous, so each needs its provider named in the file, as the Twilio rules do.
  Object.freeze({
    // Datadog API keys (32 hex) and application keys (40 hex), under a Datadog key name: DD_API_KEY, DATADOG_APP_KEY,
    // datadogApiKey, dd_application_key.
    rule_id: "datadog-api-key",
    regex: contextValue(String.raw`(?:dd|datadog)[_-]?(?:api|app(?:lication)?)[_-]?key`,
      String.raw`[0-9a-f]{32}(?:[0-9a-f]{8})?(?![A-Za-z0-9])`, "gi"),
    fileContext: /datadog|(?<![a-z])dd[_-]?(?:api|app)/i,
    placeholders: true,
  }),
  Object.freeze({
    // A Mailgun private API key: key- and 32 hex anywhere in a file that names Mailgun (the SDK's key: "key-...").
    rule_id: "mailgun-api-key",
    regex: /(?<![A-Za-z0-9_-])(?<secret>key-[0-9a-f]{32})(?![A-Za-z0-9_-])/g,
    fileContext: /mailgun/i,
    placeholders: true,
  }),
  Object.freeze({
    // The newer Mailgun key shape (32 hex, 8 hex, 8 hex) under a Mailgun key name.
    rule_id: "mailgun-api-key",
    regex: contextValue(String.raw`mailgun[_-]?(?:api[_-]?|private[_-]?|sending[_-]?)?key`,
      String.raw`[0-9a-f]{32}-[0-9a-f]{8}-[0-9a-f]{8}(?![A-Za-z0-9-])`, "gi"),
    fileContext: /mailgun/i,
    placeholders: true,
  }),
  Object.freeze({
    // A Postmark server or account token (a UUID) under a Postmark name: POSTMARK_SERVER_TOKEN, postmarkApiToken.
    rule_id: "postmark-server-token",
    regex: contextValue(String.raw`postmark[_-]?(?:server[_-]?|account[_-]?|api[_-]?)?(?:token|key)`,
      String.raw`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![A-Za-z0-9-])`, "gi"),
    fileContext: /postmark/i,
    placeholders: true,
  }),
  Object.freeze({
    // The token passed to the SDK's client: new postmark.ServerClient("..."), new AccountClient("...").
    rule_id: "postmark-server-token",
    regex: /(?:Server|Account)Client\([ \t\r\n]{0,64}(?<q>["'`])(?<secret>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?=\k<q>)/g,
    fileContext: /postmark/i,
    placeholders: true,
  }),
  Object.freeze({
    // A Resend API key: re_, 8 letters or digits, _ and 24 more, in a file that names Resend.
    rule_id: "resend-api-key",
    regex: /(?<![A-Za-z0-9_])(?<secret>re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24})(?![A-Za-z0-9_])/g,
    fileContext: /resend/i,
    placeholders: true,
  }),
  Object.freeze({
    // An Auth0 client secret (64 base64url characters) under AUTH0_CLIENT_SECRET, or under clientSecret or
    // client_secret in a file that names Auth0.
    rule_id: "auth0-client-secret",
    regex: contextValue(String.raw`(?:auth0[_-]?)?client[_-]?secret`, String.raw`[A-Za-z0-9_-]{64}(?![A-Za-z0-9_-])`, "gi"),
    fileContext: /auth0/i,
    placeholders: true,
  }),
  // T29 RS14 slice 3 (C1030; lab/T29/rs14/gitleaks-gap.md): fixed-prefix provider keys, written from each provider's
  // documented token format. inspectorOnly until a core regen carries them in secrets.yml.
  Object.freeze({
    // PlanetScale passwords (pscale_pw_), service tokens (pscale_tkn_) and OAuth tokens (pscale_oauth_).
    rule_id: "planetscale-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>pscale_(?:pw|tkn|oauth)_[A-Za-z0-9_.-]{32,64})(?![A-Za-z0-9_.-])/g,
    literals: ["pscale_"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // DigitalOcean personal (dop_v1_), OAuth (doo_v1_) and refresh (dor_v1_) tokens: 64 hex.
    rule_id: "digitalocean-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>do[opr]_v1_[0-9a-f]{64})(?![A-Za-z0-9_])/g,
    literals: ["_v1_"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Doppler personal, service, CLI, service-account, SCIM and audit tokens: dp.<kind>. and 40 to 44 characters.
    rule_id: "doppler-token",
    regex: /(?<![A-Za-z0-9_.])(?<secret>dp\.(?:pt|st|ct|sa|scim|audit)\.[A-Za-z0-9]{40,44})(?![A-Za-z0-9_])/g,
    literals: ["dp."],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // HashiCorp Vault service tokens (hvs., 90 characters or more) and batch tokens (hvb., 138 or more). The legacy
    // s. form is too short a prefix to read alone.
    rule_id: "vault-token",
    regex: /(?<![A-Za-z0-9_.])(?<secret>hvs\.[A-Za-z0-9_-]{90,300}|hvb\.[A-Za-z0-9_-]{138,400})(?![A-Za-z0-9_-])/g,
    literals: ["hvs.", "hvb."],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Shopify admin, custom-app, private-app access tokens and shared secrets: shpat_, shpca_, shppa_, shpss_ and 32 hex.
    rule_id: "shopify-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32})(?![A-Za-z0-9_])/g,
    literals: ["shp"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Linear personal API keys: lin_api_ and 40 letters or digits.
    rule_id: "linear-api-key",
    regex: /(?<![A-Za-z0-9_])(?<secret>lin_api_[A-Za-z0-9]{40})(?![A-Za-z0-9_])/g,
    literals: ["lin_api_"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // PyPI upload tokens: pypi- and a macaroon whose header encodes "pypi.org" (AgEIcHlwaS5vcmc).
    rule_id: "pypi-token",
    regex: /(?<![A-Za-z0-9_-])(?<secret>pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,400})(?![A-Za-z0-9_-])/g,
    literals: ["pypi-AgEIcHlwaS5vcmc"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Databricks personal access tokens: dapi and 32 hex, with an optional -<digit> suffix.
    rule_id: "databricks-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>dapi[0-9a-f]{32}(?:-[0-9])?)(?![A-Za-z0-9_])/g,
    literals: ["dapi"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Pulumi access tokens: pul- and 40 hex.
    rule_id: "pulumi-token",
    regex: /(?<![A-Za-z0-9_-])(?<secret>pul-[0-9a-f]{40})(?![A-Za-z0-9_])/g,
    literals: ["pul-"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Grafana service-account tokens (glsa_, 32 characters, _ and an 8-hex checksum) and Grafana Cloud tokens (glc_
    // and a base64 payload).
    rule_id: "grafana-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>glsa_[A-Za-z0-9]{32}_[0-9a-fA-F]{8}|glc_[A-Za-z0-9+/]{32,400}={0,2})(?![A-Za-z0-9_+/=])/g,
    literals: ["glsa_", "glc_"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // 1Password service-account tokens: ops_ and a long base64 JWT-like payload.
    rule_id: "onepassword-service-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>ops_eyJ[A-Za-z0-9+/]{250,2000}={0,3})(?![A-Za-z0-9_+/=])/g,
    literals: ["ops_eyJ"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Square OAuth access tokens (sq0atp-) and application secrets (sq0csp-).
    rule_id: "square-token",
    regex: /(?<![A-Za-z0-9_-])(?<secret>sq0(?:atp|csp)-[A-Za-z0-9_-]{22,43})(?![A-Za-z0-9_-])/g,
    literals: ["sq0"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Heroku API keys in the current format: HRKU-AA and 58 URL-safe characters.
    rule_id: "heroku-api-key",
    regex: /(?<![A-Za-z0-9_-])(?<secret>HRKU-AA[A-Za-z0-9_-]{58})(?![A-Za-z0-9_-])/g,
    literals: ["HRKU-AA"],
    placeholders: true,
    inspectorOnly: true,
  }),
  // T29 RS14 slice 4 (C1030; lab/T29/rs14/gitleaks-gap.md): more fixed-prefix provider keys, written from each
  // provider's documented format. inspectorOnly until a core regen carries them in secrets.yml.
  Object.freeze({
    // Postman API keys: PMAK-, 24 hex, - and 34 hex.
    rule_id: "postman-api-key",
    regex: /(?<![A-Za-z0-9_-])(?<secret>PMAK-[0-9a-f]{24}-[0-9a-f]{34})(?![A-Za-z0-9_-])/g,
    literals: ["PMAK-"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Brevo (Sendinblue) API keys: xkeysib-, 64 hex, - and 16 letters or digits.
    rule_id: "brevo-api-key",
    regex: /(?<![A-Za-z0-9_-])(?<secret>xkeysib-[0-9a-f]{64}-[A-Za-z0-9]{16})(?![A-Za-z0-9_-])/g,
    literals: ["xkeysib-"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Dynatrace API tokens: dt0c01., a 24-character public part, . and a 64-character secret part.
    rule_id: "dynatrace-token",
    regex: /(?<![A-Za-z0-9_.])(?<secret>dt0c01\.[A-Z0-9]{24}\.[A-Z0-9]{64})(?![A-Za-z0-9_])/g,
    literals: ["dt0c01."],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Atlassian API tokens: ATATT3, a long base64url body, = and an 8-hex checksum.
    rule_id: "atlassian-api-token",
    regex: /(?<![A-Za-z0-9_-])(?<secret>ATATT3[A-Za-z0-9_-]{150,300}=[0-9A-Fa-f]{8})(?![A-Za-z0-9_=-])/g,
    literals: ["ATATT3"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Cloudflare origin CA keys: v1.0-, 24 hex, - and 146 hex.
    rule_id: "cloudflare-origin-ca-key",
    regex: /(?<![A-Za-z0-9_.-])(?<secret>v1\.0-[0-9a-f]{24}-[0-9a-f]{146})(?![A-Za-z0-9_-])/g,
    literals: ["v1.0-"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Perplexity API keys: pplx- and 48 letters or digits.
    rule_id: "perplexity-api-key",
    regex: /(?<![A-Za-z0-9_-])(?<secret>pplx-[A-Za-z0-9]{48})(?![A-Za-z0-9_-])/g,
    literals: ["pplx-"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // EasyPost production API keys: EZAK and 54 letters or digits.
    rule_id: "easypost-api-key",
    regex: /(?<![A-Za-z0-9_])(?<secret>EZAK[A-Za-z0-9]{54})(?![A-Za-z0-9_])/g,
    literals: ["EZAK"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // RubyGems API keys: rubygems_ and 48 hex.
    rule_id: "rubygems-api-key",
    regex: /(?<![A-Za-z0-9_])(?<secret>rubygems_[0-9a-f]{48})(?![A-Za-z0-9_])/g,
    literals: ["rubygems_"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Prefect Cloud API keys: pnu_ and 36 letters or digits.
    rule_id: "prefect-api-key",
    regex: /(?<![A-Za-z0-9_])(?<secret>pnu_[A-Za-z0-9]{36})(?![A-Za-z0-9_])/g,
    literals: ["pnu_"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // age encryption secret keys: AGE-SECRET-KEY-1 and 58 bech32 characters.
    rule_id: "age-secret-key",
    regex: /(?<![A-Za-z0-9_-])(?<secret>AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})(?![A-Za-z0-9_-])/g,
    literals: ["AGE-SECRET-KEY-1"],
    placeholders: true,
    inspectorOnly: true,
  }),
  // T29 RS14 slice 5 (C1030; lab/T29/rs14/gitleaks-gap.md): AI providers and a few more fixed-prefix keys, written from
  // each provider's documented format. inspectorOnly until a core regen carries them in secrets.yml.
  Object.freeze({
    // Groq API keys: gsk_ and 52 letters or digits.
    rule_id: "groq-api-key",
    regex: /(?<![A-Za-z0-9_])(?<secret>gsk_[A-Za-z0-9]{52})(?![A-Za-z0-9_])/g,
    literals: ["gsk_"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Replicate API tokens: r8_ and 37 letters or digits.
    rule_id: "replicate-api-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>r8_[A-Za-z0-9]{37})(?![A-Za-z0-9_])/g,
    literals: ["r8_"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // xAI API keys: xai- and 80 letters or digits.
    rule_id: "xai-api-key",
    regex: /(?<![A-Za-z0-9_-])(?<secret>xai-[A-Za-z0-9]{80})(?![A-Za-z0-9_-])/g,
    literals: ["xai-"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // New Relic user API keys: NRAK- and 27 upper-case letters or digits.
    rule_id: "newrelic-user-api-key",
    regex: /(?<![A-Za-z0-9_-])(?<secret>NRAK-[A-Z0-9]{27})(?![A-Za-z0-9_-])/g,
    literals: ["NRAK-"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Airtable personal access tokens: pat, a 14-character id, . and 64 hex.
    rule_id: "airtable-pat",
    regex: /(?<![A-Za-z0-9_])(?<secret>pat[A-Za-z0-9]{14}\.[0-9a-f]{64})(?![A-Za-z0-9_])/g,
    literals: ["pat"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Shippo API tokens: shippo_live_ or shippo_test_ and 40 hex.
    rule_id: "shippo-api-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>shippo_(?:live|test)_[0-9a-f]{40})(?![A-Za-z0-9_])/g,
    literals: ["shippo_"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Duffel API tokens: duffel_live_ or duffel_test_ and 43 URL-safe characters.
    rule_id: "duffel-api-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>duffel_(?:live|test)_[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])/g,
    literals: ["duffel_"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Sourcegraph access tokens: sgp_, a 16-hex instance id or "local", _ and 40 hex; the older form has no instance
    // id, sgp_ and 40 hex (RS14 slice 6, C1128 low 1).
    rule_id: "sourcegraph-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>sgp_(?:(?:[0-9a-f]{16}|local)_)?[0-9a-f]{40})(?![A-Za-z0-9_])/g,
    literals: ["sgp_"],
    placeholders: true,
    inspectorOnly: true,
  }),
  // T29 RS14 slice 6 (C1030; lab/T29/rs14/gitleaks-gap.md): more fixed-prefix keys, written from each provider's
  // documented format. inspectorOnly until a core regen carries them in secrets.yml.
  Object.freeze({
    // Notion integration tokens: ntn_, 11 digits and 35 letters or digits.
    rule_id: "notion-api-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>ntn_[0-9]{11}[A-Za-z0-9]{35})(?![A-Za-z0-9_])/g,
    literals: ["ntn_"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Terraform Cloud and Enterprise API tokens: a 14-character id, .atlasv1. and 60 to 70 more.
    rule_id: "terraform-cloud-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,70})(?![A-Za-z0-9_=-])/g,
    literals: [".atlasv1."],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Fly.io tokens: fo1_ and 43 URL-safe characters, or an fm2_ macaroon of 100 or more base64 characters.
    rule_id: "flyio-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>fo1_[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])|fm2_[A-Za-z0-9+\/]{100,}={0,2})/g,
    literals: ["fo1_", "fm2_"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // OpenShift user OAuth tokens: sha256~ and 43 URL-safe characters.
    rule_id: "openshift-user-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>sha256~[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])/g,
    literals: ["sha256~"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Microsoft Teams incoming webhook URLs: the webhookb2 path with its two ids, IncomingWebhook, 32 hex and an id.
    // The host label is bounded and starts its run, so a long run of letters stays linear.
    rule_id: "microsoft-teams-webhook",
    regex: /(?<![A-Za-z0-9-])(?<secret>[a-z0-9-]{1,63}\.webhook\.office\.com\/webhookb2\/[0-9a-f-]{36}@[0-9a-f-]{36}\/IncomingWebhook\/[0-9a-f]{32}\/[0-9a-f-]{36})(?![0-9a-f-])/g,
    literals: [".webhook.office.com/webhookb2/"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Facebook (Meta) access tokens: EAA and 100 or more letters or digits.
    rule_id: "facebook-access-token",
    regex: /(?<![A-Za-z0-9_+\/-])(?<secret>EAA[A-Za-z0-9]{100,})(?![A-Za-z0-9_+\/=-])/g,
    literals: ["EAA"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Adobe client secrets: p8e- and 32 URL-safe characters.
    rule_id: "adobe-client-secret",
    regex: /(?<![A-Za-z0-9_-])(?<secret>p8e-[A-Za-z0-9_-]{32})(?![A-Za-z0-9_-])/g,
    literals: ["p8e-"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // JFrog Artifactory API keys (AKCp and 69 letters or digits) and reference tokens (cmVmd, then 59).
    rule_id: "artifactory-token",
    regex: /(?<![A-Za-z0-9_+\/-])(?<secret>AKCp[A-Za-z0-9]{69}|cmVmd[A-Za-z0-9]{59})(?![A-Za-z0-9_+\/=-])/g,
    literals: ["AKCp", "cmVmd"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Clojars deploy tokens: CLOJARS_ and 60 lower-case letters or digits.
    rule_id: "clojars-api-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>CLOJARS_[a-z0-9]{60})(?![A-Za-z0-9_])/g,
    literals: ["CLOJARS_"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Infracost API keys: ico- and 32 letters or digits.
    rule_id: "infracost-api-key",
    regex: /(?<![A-Za-z0-9_-])(?<secret>ico-[A-Za-z0-9]{32})(?![A-Za-z0-9_-])/g,
    literals: ["ico-"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // MaxMind license keys: 6 letters or digits, _, 29 more, then _mmk.
    rule_id: "maxmind-license-key",
    regex: /(?<![A-Za-z0-9_])(?<secret>[A-Za-z0-9]{6}_[A-Za-z0-9]{29}_mmk)(?![A-Za-z0-9_])/g,
    literals: ["_mmk"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // ReadMe API keys: rdme_ and 70 lower-case letters or digits.
    rule_id: "readme-api-key",
    regex: /(?<![A-Za-z0-9_])(?<secret>rdme_[a-z0-9]{70})(?![A-Za-z0-9_])/g,
    literals: ["rdme_"],
    placeholders: true,
    inspectorOnly: true,
  }),
  // T29 RS14 slice 8 (C1030; lab/T29/rs14/gitleaks-gap.md): the last fixed-prefix keys in the gap file, written from
  // each provider's documented format. inspectorOnly until a core regen carries them in secrets.yml.
  Object.freeze({
    // 1Password account secret keys: A3-, a 6-character account id, then 11 or 6-and-5 characters, and three or four groups of 5.
    rule_id: "onepassword-secret-key",
    regex: /(?<![A-Za-z0-9_-])(?<secret>A3-[A-Z0-9]{6}-(?:[A-Z0-9]{11}|[A-Z0-9]{6}-[A-Z0-9]{5})-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5})(?![A-Za-z0-9_-])/g,
    literals: ["A3-"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // ClickHouse Cloud API key secrets: 4b1d and 38 letters or digits.
    rule_id: "clickhouse-cloud-key",
    regex: /(?<![A-Za-z0-9_])(?<secret>4b1d[A-Za-z0-9]{38})(?![A-Za-z0-9_])/g,
    literals: ["4b1d"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Flutterwave secret keys (FLWSECK-, 32 hex, -X; _TEST in test mode) and encryption keys (FLWSECK and 12 hex).
    rule_id: "flutterwave-key",
    regex: /(?<![A-Za-z0-9_-])(?<secret>FLWSECK(?:_TEST)?-[0-9a-f]{32}-X|FLWSECK(?:_TEST)?[0-9a-f]{12})(?![A-Za-z0-9_-])/g,
    literals: ["FLWSECK"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Frame.io developer tokens: fio-u- and 64 URL-safe characters.
    rule_id: "frameio-api-token",
    regex: /(?<![A-Za-z0-9_-])(?<secret>fio-u-[A-Za-z0-9_=-]{64})(?![A-Za-z0-9_=-])/g,
    literals: ["fio-u-"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Harness personal and service account tokens: pat. or sat., then three dot-separated parts of 22, 24 and 20.
    rule_id: "harness-api-key",
    regex: /(?<![A-Za-z0-9_.])(?<secret>pat\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{20}|sat\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{20})(?![A-Za-z0-9_.-])/g,
    literals: ["pat.", "sat."],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // 42 intra application secrets: s-s4t2ud- or s-s4t2af- and 64 hex.
    rule_id: "intra42-client-secret",
    regex: /(?<![A-Za-z0-9_-])(?<secret>s-s4t2(?:ud|af)-[0-9a-f]{64})(?![A-Za-z0-9_-])/g,
    literals: ["s-s4t2"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Octopus Deploy API keys: API- and 26 upper-case letters or digits.
    rule_id: "octopus-deploy-api-key",
    regex: /(?<![A-Za-z0-9_-])(?<secret>API-[A-Z0-9]{26})(?![A-Za-z0-9_-])/g,
    literals: ["API-"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // Scalingo API tokens: tk-us- and 48 URL-safe characters.
    rule_id: "scalingo-api-token",
    regex: /(?<![A-Za-z0-9_-])(?<secret>tk-us-[A-Za-z0-9_-]{48})(?![A-Za-z0-9_-])/g,
    literals: ["tk-us-"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    // SettleMint personal, application and service tokens: sm_pat_, sm_aat_ or sm_sat_ and 16 letters or digits.
    rule_id: "settlemint-token",
    regex: /(?<![A-Za-z0-9_])(?<secret>sm_(?:pat|aat|sat)_[A-Za-z0-9]{16})(?![A-Za-z0-9_])/g,
    literals: ["sm_"],
    placeholders: true,
    inspectorOnly: true,
  }),
  Object.freeze({
    rule_id: "anthropic-api-key",
    regex: /(?<![A-Za-z0-9_-])(?<secret>sk-ant-[A-Za-z0-9_-]{32,300})(?![A-Za-z0-9_-])/g,
    placeholders: true,
  }),
  Object.freeze({
    // Bot, user and legacy tokens, app-level tokens (xapp-) and rotating tokens (xoxe.xoxp-, xoxe-).
    rule_id: "slack-token",
    regex: /(?<![A-Za-z0-9_.-])(?<secret>xox[baprs]-[0-9]{6,20}-[A-Za-z0-9-]{10,200}|xapp-[0-9]-[A-Z0-9]{8,20}-[0-9]{6,20}-[A-Za-z0-9]{20,200}|xoxe(?:\.xox[bp])?-[0-9]-[A-Za-z0-9-]{20,300})(?![A-Za-z0-9_-])/g,
    placeholders: true,
  }),
  Object.freeze({
    rule_id: "slack-webhook-url",
    regex: /(?<secret>hooks\.slack\.com\/(?:services|workflows|triggers)\/T[A-Z0-9]{6,20}\/[AB][A-Z0-9]{6,20}\/[A-Za-z0-9]{20,64})(?![A-Za-z0-9])/g,
    placeholders: true,
  }),
  Object.freeze({
    rule_id: "google-api-key",
    regex: /(?<![A-Za-z0-9_-])(?<secret>AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_-])/g,
    placeholders: true,
  }),
  Object.freeze({
    // An API key SID (SK + 32 hex) only in a file that names or imports Twilio, since SK + 32 hex alone is too generic.
    rule_id: "twilio-api-key",
    regex: /(?<![A-Za-z0-9])(?<secret>SK[0-9a-fA-F]{32})(?![A-Za-z0-9])/g,
    fileContext: /twilio/i,
    placeholders: true,
  }),
  Object.freeze({
    // The auth token: 32 hex after TWILIO_AUTH_TOKEN, or after authToken / auth_token in a file that names Twilio.
    rule_id: "twilio-auth-token",
    regex: contextValue(String.raw`(?:twilio[_-]?)?auth[_-]?token`, String.raw`[0-9a-f]{32}(?![A-Za-z0-9])`, "gi"),
    fileContext: /twilio/i,
    placeholders: true,
  }),
  Object.freeze({
    // The auth token passed by position after a literal account SID, in a file that names Twilio: the SDKs'
    // twilio("AC...", "..."), new Twilio(...), Client(...), Twilio.init(...). A placeholder (a SID or token with fewer
    // than 6 distinct hex digits, such as AC000...0) is not a finding. An env-read SID is the next pattern.
    rule_id: "twilio-auth-token",
    regex: /\([ \t\r\n]{0,64}(?<q1>["'`])AC(?<sid>[0-9a-fA-F]{32})\k<q1>[ \t\r\n]{0,64},[ \t\r\n]{0,64}(?<q2>["'`])(?<secret>[0-9a-fA-F]{32})(?=\k<q2>)/g,
    fileContext: /twilio/i,
    placeholders: true,
    validate: (secret, { groups }) => [secret, groups.sid].every((v) => new Set(v.toLowerCase()).size >= 6),
  }),
  Object.freeze({
    // T29 weak spot (P2 C823): the same call with the SID read at run time and the token written in, in a file that
    // names Twilio: twilio(process.env.TWILIO_ACCOUNT_SID, "..."), Client(os.environ["..."], ...), Client(os.getenv("..."),
    // ...), Twilio::REST::Client.new(ENV['...'], ...), Twilio.init(System.getenv("..."), ...), new Client($sid, ...),
    // twilio(config.twilio.accountSid, ...). The first argument is a name, a dotted path, [ "key" ] steps and at most
    // one call on a quoted key, and it must name a SID or an account, so a digest compared in a Twilio file is not a
    // token. Each part of it starts on its own character (`.`, `[`, `(`), so a near miss costs one pass.
    rule_id: "twilio-auth-token",
    regex: /\([ \t\r\n]{0,64}(?<sid>\$?[A-Za-z_][\w$]{0,64}(?:(?:\.|::)[A-Za-z_$][\w$]{0,64}|\[[ \t]{0,8}["'][\w.-]{1,64}["'][ \t]{0,8}\]){0,8}(?:\([ \t]{0,8}["'][\w.-]{1,64}["'][ \t]{0,8}\))?)[ \t\r\n]{0,64},[ \t\r\n]{0,64}(?<q2>["'`])(?<secret>[0-9a-fA-F]{32})(?=\k<q2>)/g,
    fileContext: /twilio/i,
    placeholders: true,
    validate: (secret, { groups }) => namesSid(groups.sid) && new Set(secret.toLowerCase()).size >= 6,
  }),
  Object.freeze({
    rule_id: "sendgrid-api-key",
    regex: /(?<![A-Za-z0-9_-])(?<secret>SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])/g,
    placeholders: true,
  }),
  Object.freeze({
    // JWT_SECRET, SECRET_KEY, SESSION_SECRET in any case and spelling (jwtSecret, jwt_secret, secretKey), also with a
    // prefix such as APP_JWT_SECRET. Supabase's and AWS's
    // names have their own rules. A fallback: dropped when a specific rule (STRIPE_SECRET_KEY=sk_live_...) found
    // something on the same line.
    rule_id: "generic-app-secret",
    fallback: true,
    fileContext: /secret/i,
    regex: contextValue(String.raw`(?<!SUPABASE_)(?<!AWS_)(?:jwt[_-]?secret|secret[_-]?key|session[_-]?secret)` +
      String.raw`(?![A-Za-z0-9])`, String.raw`[^\s"'#,;]{24,512}`, "gi"),
    // In a config file, or quoted, a value is code only by the password rules' whole-value test: a bracket in
    // it is part of the secret. In source code a capture cut at a quote must still read as code (isCodeReference).
    validate: (secret, ctx) => looksRandom(secret) && !isVariableReference(secret) &&
      !(CONFIG_FILE.test(ctx.path) || /["']/.test(ctx.text[ctx.index - 1] ?? "")
        ? isCodeValue(secret, /["']/.test(ctx.text[ctx.index - 1] ?? "")) : isCodeReference(secret)) &&
      !isClearPlaceholder(secret) && !PLACEHOLDER_PASSWORDS.has(secret.toLowerCase()),
  }),
  // T29 FP2 (T29-P1-C707): a secret under a name no other pattern knows, in any file: NEXTAUTH_SECRET, AUTH_SECRET,
  // COOKIE_SECRET, webhookSecret, ENCRYPTION_KEY, SIGNING_KEY, ACME_API_KEY, ACME_ACCESS_TOKEN. The same value test as
  // generic-app-secret (24+ characters, two of lower case, upper case and digits, not a variable, code or a
  // placeholder). Names the other rules read are left to them (namedSecretIsMine), and so are keys public by design
  // (publishable, anon, NEXT_PUBLIC_). Both forms are fallbacks: a specific rule's hit on the line wins.
  Object.freeze({
    rule_id: "generic-named-secret",
    fallback: true,
    placeholders: true,
    fileContext: NAMED_SECRET_HINT,
    // contextValue with a template literal's opening backtick allowed too, outside the value
    regex: new RegExp(String.raw`(?<![A-Za-z0-9])(?<name>${NAMED_SECRET_NAMES})(?![A-Za-z0-9])${ASSIGN}\x60?(?<secret>${NAMED_SECRET_VALUE})`, "gi"),
    validate: (secret, ctx) => namedSecretIsMine(ctx.groups.name, ctx.path) && namedSecretValue(secret, ctx),
  }),
  // The same names in a Kubernetes env entry or an ECS name/value pair (- name: ENCRYPTION_KEY, value: "...").
  Object.freeze({
    rule_id: "generic-named-secret",
    fallback: true,
    placeholders: true,
    fileContext: NAMED_SECRET_HINT,
    regex: nameValue(String.raw`(?<name>${NAMED_SECRET_NAMES})`, NAMED_SECRET_VALUE),
    validate: (secret, ctx) => namedSecretIsMine(ctx.groups.name, ctx.path) && namedSecretValue(secret, ctx),
  }),
  // A password key with a literal value in a config file: a quoted value up to its closing quote, or a bare
  // value up to the end of its line (before a comment or a comma). Several words are a passphrase, a finding.
  // A fallback: database-password-config wins on the same line.
  // A quoted value runs to its own closing quote, so it may hold the other kind (it's), after a YAML tag or anchor.
  configPassword(String.raw`(?:${YAML_PROPS_SOURCE}[ \t]{1,40}){0,2}(?<q>["'])(?<secret>(?:(?!\k<q>)[^\r\n]){1,256})(?=\k<q>)`),
  configPassword(String.raw`(?<secret>[^\s"'#,;][^\r\n#;]{0,255}?)(?=[ \t]{0,40}(?:[#;][^\n]{0,2048}|,[ \t]{0,40})?\r?$)`,
    { bare: true }),
  // The same starting with , ; or #, where that is no comment.
  configPassword(String.raw`(?<secret>[#,;][^\r\n#;]{1,255}?)(?=[ \t]{0,40}(?:[#;][^\n]{0,2048}|,[ \t]{0,40})?\r?$)`,
    { bare: true, pathContext: LEADING_PUNCT_FILE }),
  // The same two forms under a YAML key named secret alone, judged on its nested path.
  configPassword(String.raw`(?:${YAML_PROPS_SOURCE}[ \t]{1,40}){0,2}(?<q>["'])(?<secret>(?:(?!\k<q>)[^\r\n]){1,256})(?=\k<q>)`,
    { keySource: YAML_SECRET_KEY, pathContext: YAML_FILE, nested: true }),
  configPassword(String.raw`(?<secret>[^\s"'#,;][^\r\n#;]{0,255}?)(?=[ \t]{0,40}(?:[#;][^\n]{0,2048}|,[ \t]{0,40})?\r?$)`,
    { keySource: YAML_SECRET_KEY, pathContext: YAML_FILE, nested: true, bare: true }),
  // A quoted value longer than the cap, in YAML and TOML: a finding too.
  configPassword(String.raw`(?:${YAML_PROPS_SOURCE}[ \t]{1,40}){0,2}(?<q>["'])(?<secret>(?:(?!\k<q>)[^\r\n]){257})`,
    { overCap: true, pathContext: YAML_OR_TOML_FILE }),
  // A bare value longer than the cap above: its first 257 characters, a finding (the cap must not fail open).
  configPassword(String.raw`(?<secret>[^\s"'#,;][^\r\n#;]{256})`, { bare: true, overCap: true }),
  // A YAML flow map or sequence that holds a quote ({primary: "lit"}, ["lit"]), which the bare form above stops at
  //, after a tag or anchor (!!map).
  configPassword(String.raw`(?:${YAML_PROPS_SOURCE}[ \t]{1,40}){0,2}(?<secret>[{[][^\r\n"']{0,255}["'][^\r\n]{0,255}?[}\]])` +
    String.raw`(?=[ \t]{0,40}(?:#[^\n]{0,2048})?\r?$)`, { bare: true, flow: true }),
  // One-line JSON: a password key after { or , on its line, and its quoted value.
  configPassword(String.raw`"(?<secret>[^"\r\n]{1,256})(?=")`, { keySource: JSON_KEY, pathContext: JSON_FILE }),
  // Dockerfile ENV and ARG: KEY="value" or KEY=value among other pairs, and ENV KEY value.
  configPassword(String.raw`(?<q>["'])(?<secret>(?:(?!\k<q>)[^\r\n]){1,256})(?=\k<q>)`,
    { keySource: DOCKER_KEY, pathContext: DOCKERFILE }),
  configPassword(String.raw`(?<secret>[^\s"'][^\s]{0,255}?)(?=[ \t]|\\?\r?$)`, { keySource: DOCKER_KEY, pathContext: DOCKERFILE }),
  configPassword(String.raw`(?<secret>[^\s="'][^\r\n]{0,255}?)(?=[ \t]{0,40}\\?\r?$)`,
    { keySource: DOCKER_LEGACY_KEY, pathContext: DOCKERFILE, ownDbKeys: true }),
  // The same pairs on a continuation line of an ENV or ARG block.
  configPassword(String.raw`(?<q>["'])(?<secret>(?:(?!\k<q>)[^\r\n]){1,256})(?=\k<q>)`,
    { keySource: DOCKER_CONTINUED_KEY, pathContext: DOCKERFILE, continued: true }),
  configPassword(String.raw`(?<secret>[^\s"'][^\s]{0,255}?)(?=[ \t]|\\?\r?$)`,
    { keySource: DOCKER_CONTINUED_KEY, pathContext: DOCKERFILE, continued: true }),
  // XML: a password element's text, a name or key attribute's value attribute or text, and a password attribute.
  configPassword(String.raw`(?<secret>[^<\r\n]{1,256})(?=</)`, { keySource: XML_ELEMENT_KEY, pathContext: XML_FILE, ownDbKeys: true }),
  configPassword(String.raw`[^<>]{0,200}?(?<![\w.:-])value[ \t]{0,10}=[ \t]{0,10}${XML_VALUE}`,
    { keySource: XML_NAMED_KEY, pathContext: XML_FILE, ownDbKeys: true }),
  configPassword(String.raw`[^<>/]{0,200}>(?<secret>[^<\r\n]{1,256})(?=</)`,
    { keySource: XML_NAMED_KEY, pathContext: XML_FILE, ownDbKeys: true }),
  configPassword(XML_VALUE,
    { keySource: XML_ATTRIBUTE_KEY, pathContext: XML_FILE, ownDbKeys: true }),
  configPassword("", { keySource: XML_VALUE_FIRST, pathContext: XML_FILE, ownDbKeys: true }),
  ...[XML_CDATA, XML_OWN_LINE].map((value) => configPassword(value,
    { keySource: XML_ELEMENT_KEY, pathContext: XML_FILE, ownDbKeys: true })),
  ...[XML_CDATA, XML_OWN_LINE, XML_NESTED_VALUE].map((value) => configPassword(String.raw`[^<>/]{0,200}>${value}`,
    { keySource: XML_NAMED_KEY, pathContext: XML_FILE, ownDbKeys: true })),
  Object.freeze({
    // Password=x; or Pwd=x; in an ADO.NET, SQL Server or Npgsql connection string (Server=, Data Source= or Host= on
    // the line).
    rule_id: "config-password",
    regex: /(?<![A-Za-z0-9_])(?:password|pwd)[ \t]{0,40}=[ \t]{0,40}(?<secret>[^;"'\r\n]{1,256}?)(?=[ \t]{0,40}(?:;|["']|\r?$))/gim,
    pathContext: CONNECTION_FILE,
    fileContext: /(?:server|data[ \t]+source|host)[ \t]*=/i,
    fallback: true,
    location: true,
    inspectorOnly: true,
    validate: (secret, { line, path }) => /(?:^|[;"'\s])(?:server|data[ \t]+source|host)[ \t]*=/i.test(line) &&
      configPasswordIsSecret(secret.trim(), () => connectionHosts(line), path, { slots: true }),
  }),
  Object.freeze({
    // A literal of 20 or more characters under a service-role key name, in any file. A fallback: the JWT and
    // sb_secret_ rules win on the same line.
    rule_id: "supabase-service-role-config",
    regex: contextValue(SERVICE_ROLE_NAMES, String.raw`[^\s"'#,;]{20,2048}(?![^\s"'#,;])`, "gi"),
    fileContext: /service.?role|supabase.?service/i,
    fallback: true,
    location: true,
    inspectorOnly: true,
    // An environment variable's name (SUPABASE_SERVICE_ROLE_KEY) is not a value; a code reference may end with a
    // TypeScript ! or ? (process.env.SUPABASE_SERVICE_ROLE_KEY!).
    validate: (secret) => !isVariableReference(secret) && !isCodeReference(secret.replace(/[!?]+$/, "")) &&
      !isClearPlaceholder(secret) && !/^[A-Z][A-Z0-9_]*$/.test(secret) && !/^sb_publishable_/.test(secret) &&
      !publicJwt(secret),
  }),
  Object.freeze({
    // scheme://user:password@host for schemes the database URL rules don't cover (https, smtp, ftp, ldap, ...).
    rule_id: "url-userinfo-password",
    regex: new RegExp(String.raw`(?<![A-Za-z0-9+.-])(?<scheme>[A-Za-z][A-Za-z0-9+.-]{1,30}):\/\/` +
      atomic("user", String.raw`[^\s:/@'"\`]{1,128}`) + ":" + atomic("secret", String.raw`[^\s@/'"\`]{1,256}`) +
      String.raw`(?=@[A-Za-z0-9[])`, "g"),
    fileContext: /:\/\/[^\s:/@]{1,128}:[^\s@/]{1,256}@/,
    fallback: true,
    location: true,
    inspectorOnly: true,
    validate: (secret, { groups, after }) => !DB_URL_SCHEMES.test(groups.scheme.replace(/^jdbc:/i, "")) &&
      passwordIsSecret(secret, hostsAfterPassword(after)),
  }),
  Object.freeze({
    // password: "...", PASSWORD = '...', password="..." (a keyword argument), Password = "..." (a C# initializer), any
    // identifier ending in password, passwd, pwd, pass or passphrase, with a quoted literal, beside a connection.
    rule_id: "source-password",
    regex: /(?<![A-Za-z0-9_$])["']?[\w$]{0,60}?(?:pass(?:word|wd|phrase)?|pwd)(?![A-Za-z0-9_$])["']?[ \t]{0,40}(?::|=>|=(?!=))[ \t]{0,40}(?<q>["'`])(?<secret>(?:(?!\k<q>)[^\r\n]){1,256})(?=\k<q>)/gi,
    pathContext: SOURCE_CODE_FILE,
    fileContext: SOURCE_PASSWORD_HINT,
    fallback: true,
    placeholders: true,
    validate: (secret, ctx) => {
      const around = sourceWindow(ctx);
      return (CONN_KEY.test(around) || CONN_CALL.test(around)) && sourcePasswordIsSecret(secret, ctx, sourceHosts(around));
    },
  }),
  Object.freeze({
    // Positional: new Sequelize("db", "user", "password", ...) and DriverManager.getConnection(url, "user", "password").
    rule_id: "source-password",
    regex: /(?:new[ \t]{1,40}Sequelize|getConnection)[ \t]{0,40}\([ \t\r\n]{0,40}[^,()\r\n]{1,512},[ \t\r\n]{0,40}(?<u>["'])[^"'\r\n]{0,256}\k<u>[ \t\r\n]{0,40},[ \t\r\n]{0,40}(?<q>["'])(?<secret>(?:(?!\k<q>)[^\r\n]){1,256})(?=\k<q>)/g,
    pathContext: SOURCE_CODE_FILE,
    fileContext: SOURCE_PASSWORD_HINT,
    fallback: true,
    placeholders: true,
    validate: (secret, ctx) => sourcePasswordIsSecret(secret, ctx, sourceHosts(sourceWindow(ctx))),
  }),
]);
