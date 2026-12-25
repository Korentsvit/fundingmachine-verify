// What a certificate page needs beside common.mjs (docs/HOSTED_PAGE.md, sections 12 and 14): the certificate read by the
// verifier's own reader, and the question to the Ledger about its keys. index.html and many.html import it.
import { b64 } from "./common.mjs";

export const plural = (n, one, many = `${one}s`) => `${n.toLocaleString("en-GB")} ${n === 1 ? one : many}`;

// What the certificate names, read by the verifier's own reader, so that this page and the verdict never read two
// different certificates out of one file.
const READER = `
import base64, hashlib
from importlib.util import find_spec
from fmverify.base58 import ed25519_did_key
from fmverify.pdf import extract
page_reads_map = find_spec("fmverify.authorship") is not None
def page_enclosed(b64, name):
    return base64.b64encode(extract(base64.b64decode(b64), name)).decode()
def page_read(b64):
    raw = base64.b64decode(b64)
    out = {"pdf": raw.startswith(b"%PDF-"), "contract": None, "proofs": []}
    try:
        c = json.loads((extract(raw) if out["pdf"] else raw).decode("utf-8"))
    except Exception:
        return json.dumps(out)
    def at(o, *keys):
        for k in keys:
            o = o.get(k) if isinstance(o, dict) else None
        return o
    def text(v):
        return v if isinstance(v, str) else None
    # The same certificate comes as JSON and inside a PDF, and is issued again under its id once it is anchored.
    out["id"] = text(at(c, "id")) or text(at(c, "certificate_id")) or hashlib.sha256(json.dumps(c, sort_keys=True).encode("utf-8", "replace")).hexdigest()
    s = at(c, "credentialSubject")
    if isinstance(s, dict):
        out["contract"] = text(s.get("contract"))
        a = at(s, "ledger_root", "anchor")
        out.update(has_root=isinstance(at(s, "ledger_root"), dict), has_anchor=isinstance(a, dict), anchor_root=text(at(a, "root")),
                   issuer=text(at(c, "issuer", "id")), issued=text(at(c, "validFrom")), covers=text(at(s, "document", "exported_sha256")), scope=text(s.get("scope_statement")),
                   about=text(s.get("doc_id")), events=at(s, "chain", "events"), shares={k: text(at(s, "authorship", "document", "percent", k)) for k in ("human_typed", "imported", "tool_generated", "tool_edited")})
        proof = at(a, "opentimestamps", "proof_b64")
    else:
        a = at(c, "anchor")
        out.update(contract=text(at(c, "contract")), has_root=True, has_anchor=True, anchor_root=text(at(a, "root")),
                   issuer=text(at(c, "issuer", "public_key")), issued=text(at(c, "issued_at")), covers=None, scope=text(at(c, "scope_statement")), about=text(at(c, "record", "record_id")), events=at(c, "record", "events"))
        proof = at(a, "opentimestamps_b64")
    if isinstance(proof, str):
        out["proofs"] = [proof]
    tokens = at(a, "rfc3161")
    out["tokens"] = [text(at(t, "gen_time")) for t in tokens] if isinstance(tokens, list) else []
    try: # the key as the Ledger names it: a record certificate gives it in hex
        out["did"] = out["issuer"] if out["issuer"].startswith("did:key:") else ed25519_did_key(bytes.fromhex(out["issuer"]))
    except Exception:
        out["did"] = None
    return json.dumps(out)
`;
export const prepare = (py) => py.runPython(READER);
export function enclosed(py, bytes, name) {
  py.globals.set("CERTIFICATE", b64(bytes));
  py.globals.set("ENCLOSED", name);
  return Uint8Array.from(atob(py.runPython("page_enclosed(CERTIFICATE, ENCLOSED)")), (c) => c.charCodeAt(0));
}
export function readCertificate(py, bytes) {
  py.globals.set("CERTIFICATE", b64(bytes));
  return JSON.parse(py.runPython("page_read(CERTIFICATE)"));
}

// Whether the Ledger made the key (its docs/KEYS.md, Is a key ours): asked only when the reader presses, and only for the
// keys certificates rest on. The answer is the Ledger's word, so it stands beside the verdict and changes nothing in it.
const KEYS = "https://fundingmachine-ledger.vercel.app/api/keys";
// The first time that anyone but the issuer's keys gives: a token's own time, which the verifier has held against the one
// the certificate states, or the time in the header of a Bitcoin block. `headers` is the headers' text. Null when no such
// proof was checked and held.
export function fixedAt(verdict, cert, headers) {
  const held = (id) => verdict.checks.some((c) => c.id.endsWith(id) && (c.status === "pass" || c.status === "warn"));
  const times = (cert.tokens || []).filter((t, i) => t && held(`.rfc3161.${i}`)).map((t) => new Date(t).getTime());
  if (held(".opentimestamps")) {
    // A proof can name several blocks and the verdict does not say which one held, so the latest stands for them all.
    const blocks = [...headers.matchAll(/^\d+\s+[0-9a-fA-F]{136}([0-9a-fA-F]{8})/gm)].map((m) => parseInt(m[1].match(/../g).reverse().join(""), 16) * 1000);
    if (blocks.length) times.push(Math.max(...blocks));
  }
  const known = times.filter((t) => !Number.isNaN(t));
  return known.length ? new Date(Math.min(...known)).toISOString() : null;
}

const day = (iso) => { const d = new Date(typeof iso === "string" ? iso : NaN); if (Number.isNaN(d.getTime())) throw new Error("a time in the answer cannot be read"); return `${d.toISOString().slice(0, 16).replace("T", " ")} UTC`; };
export async function askKey(did) {
  const r = await fetch(`${KEYS}?did=${encodeURIComponent(did)}`, { cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer", signal: AbortSignal.timeout(20000) });
  const said = await r.json();
  if (r.status === 404 && said && said.error && said.error.code === "key_unknown") return null;
  const k = r.status === 200 && said && said.contract === "ledger-keys/v0" && said.key;
  if (!k || k.did !== did) throw new Error(`the Ledger answered in a way this page does not read (status ${r.status})`);
  if (!["active", "retired", "compromised"].includes(k.status)) throw new Error("the Ledger gave a status this page does not know");
  return k;
}
// What the answer means for the key that issued the certificate.
function issuerKey(k, issued) {
  if (!k) return [false, "No.", "The Ledger did not make this key, so it did not issue this certificate."];
  if (k.status === "active") return [true, "Yes.", "The Ledger made this key and signs with it today."];
  if (k.status === "retired" && !(new Date(issued || NaN) <= new Date(k.until))) {
    return [false, "Take care.", `The Ledger made this key and stopped signing with it on ${day(k.until)}. This certificate ${issued ? `says it was issued on ${day(issued)}, after that` : "does not say when it was issued"}. Ask the Ledger about it before you rely on it.`];
  }
  if (k.status === "retired") return [true, "Yes.", `The Ledger made this key and stopped signing with it on ${day(k.until)}. What it signed before then still counts. The date on this certificate is what the key's holder wrote.`];
  return [false, "Take care.", `The Ledger made this key, and the key leaked. The Ledger recorded the leak on ${day(k.compromised_at)}, and it can have happened earlier. `
    + "Rely on this certificate only if its anchor shows that it existed before the leak."];
}
// And for an earlier key, which signed the hour's root and handed over (docs/INPUTS.md, ledger-certificate/v0.3). A handover
// at or after the leak does not count, and its own time is only what the key's holder wrote: any leak needs a look.
function earlierKey(k, at, leak) {
  if (!k) return [false, "No.", "The Ledger did not make an earlier key this certificate rests on, so it did not issue this certificate."];
  if (k.status === "compromised" || leak) { // the certificate can name a leak too: the earlier time counts
    const known = [k.compromised_at, leak].filter(Boolean).sort((p, q) => new Date(p) - new Date(q))[0];
    const late = !(new Date(at) < new Date(known));
    return [false, late ? "No." : "Take care.", `An earlier key this certificate rests on leaked. The leak was recorded on ${day(known)}, and it can have happened earlier. `
      + (late ? "The key handed over to the next one after that, which does not count." : "Ask the Ledger about this certificate before you rely on it.")];
  }
  if (k.status === "active") return [false, "Take care.", "The Ledger still signs with an earlier key that, by this certificate, had been replaced. Ask the Ledger about it before you rely on it."];
  if (!(new Date(at) <= new Date(k.until))) return [false, "Take care.", `The Ledger stopped signing with an earlier key on ${day(k.until)}, and by this certificate that key signed the next one in later, on ${day(at)}. Ask the Ledger about it before you rely on it.`];
  return [true, "Yes.", "The Ledger also made the earlier key that signed this hour's root, and has replaced it since."];
}
// Every answer a certificate needs, `ask` being askKey or the same from memory. The issuer's key first: a forged handover
// can end in no key of the Ledger's, and one such answer settles it.
export async function askAbout(ask, did, issued, earlier, fixed) {
  const issuer = await ask(did);
  const said = [issuerKey(issuer, issued)];
  let root = issuer; // the key that signed the hour's root: the first of the earlier ones, or the issuer's own
  for (const [i, q] of earlier.entries()) {
    if (said.at(-1)[1] === "No.") return said;
    const k = await ask(q.did);
    if (i === 0) root = k;
    said.push(earlierKey(k, q.handed_over_at, q.compromised_at));
  }
  if (said.at(-1)[1] !== "No.") said.push(...outsideTime(root, fixed, !earlier.length));
  return said;
}
// A stolen key can write any date it likes, and nobody can make an outside proof in the past. So a root signed by a key the
// Ledger has stopped using must have been seen from outside while the key was in use, or within a day: an hour is sealed
// and anchored after it ends, and Bitcoin takes hours more.
const ANCHORING = 24 * 3600 * 1000;
function outsideTime(k, fixed, issuers) {
  if (!k || k.status === "active") return [];
  const end = [k.until, k.compromised_at].filter(Boolean).sort((p, q) => new Date(p) - new Date(q))[0];
  if (!fixed) {
    return issuers ? [[false, "Take care.", `The Ledger stopped using this key on ${day(end)}, and nothing outside the issuer shows that this record existed before then. Its dates are only what the key's holder wrote. Ask the Ledger for the certificate again.`]] : [];
  }
  if (new Date(fixed) - new Date(end) <= ANCHORING) return [];
  return [[false, "Take care.", `The Ledger stopped using the key that signed this hour's root on ${day(end)}, and the first proof from outside is later, from ${day(fixed)}. So nothing outside shows that this record existed while the key was in use. Ask the Ledger about it before you rely on it.`]];
}
export const KEYS_NOTE = "fundingmachine-ledger.vercel.app, FundingMachine's own server, which also sees your IP address. Nothing else is sent.";

// The changes made after a signature and before the certificate's own, each with the reason its event carries (contract
// ledger-event/v0.2). The verifier checked events 1 to `n`, the last one the certificate covers, and passed over anything
// else in the file. So only a file that holds exactly those, once each and in order, is listed: otherwise the answer is
// null. What comes after `n` was not checked and is only counted. An event holds hashes and codes, never the words.
const CHANGES = {
  "edit.insert": "Text was added", "edit.delete": "Text was deleted", "edit.replace": "Text was replaced", "edit.move": "Text was moved",
  "import.paste": "Text was pasted in", "tool.generate": "A tool wrote text", "tool.edit": "A tool changed text",
  "evidence.bind": "A source was attached", "evidence.unbind": "A source was detached",
  "capture.resync": "The record was brought up to date with a text changed outside it",
};
const REASONS = {
  correction: "A correction", clarification: "A clarification", reviewer_request: "A reviewer asked for it", funder_request: "The funder asked for it",
  new_evidence: "New evidence", formatting: "Formatting only", other: "Another reason",
  not_stated: "Asked, and none was given", not_known: "Not known: changed outside the record, so nobody was asked",
};
const UNASKED = "No reason was asked for after signing: this version of the record has no place for one";
// Every version records why a source was detached, beside any reason for the change after signing.
const DETACHED = { wrong_source: "it was the wrong source", superseded: "it was superseded", withdrawn: "it was withdrawn", other: "for another reason" };
export function changesAfterSigning(events, n) {
  const numbered = events.filter((e) => e !== null && typeof e === "object" && Number.isInteger(e.seq));
  const covered = numbered.filter((e) => e.seq <= n);
  if (covered.length !== n || covered.some((e, i) => e.seq !== i + 1)) return null;
  const signed = [], changes = [];
  for (const e of covered) {
    if (e.type === "sign") signed.push(e.seq);
    else if (signed.length && Object.hasOwn(CHANGES, e.type)) {
      const why = e.payload.change_reason;
      changes.push({ seq: e.seq, ts: e.ts, after: signed[signed.length - 1], what: e.type === "evidence.unbind" ? `${CHANGES[e.type]}: ${DETACHED[e.payload.reason] || e.payload.reason}` : CHANGES[e.type],
        reason: why ? REASONS[why.code] || `The code "${why.code}"` : UNASKED, note: Boolean(why && why.note_hash) });
    }
  }
  const reasons = new Map();
  for (const c of changes) reasons.set(c.reason, (reasons.get(c.reason) || 0) + 1);
  return { signed, changes, reasons: [...reasons].sort((a, b) => b[1] - a[1]), later: numbered.length - n };
}
