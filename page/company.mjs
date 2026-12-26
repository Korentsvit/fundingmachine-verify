// Does a company list a certificate's key at its own web address? (docs/HOSTED_PAGE.md, section 15.) The company adds a TXT
// record to its domain, the reader types the address they already know the company by, and two public resolvers are asked.
// Nothing in a certificate or a file ever suggests an address: a forger would name their own.
export const PREFIX = "_provenance-ledger";
export const RESOLVERS = [
  // edns_client_subnet=0.0.0.0/0 keeps the reader's network out of what the resolver passes on to the company's own servers.
  ["dns.google", (name) => `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=TXT&edns_client_subnet=0.0.0.0/0`],
  ["cloudflare-dns.com", (name) => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=TXT`],
];
const DID = /^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{44}$/;
export const recordFor = (did) => `ledger-key=${did}`;

// The domain in what the reader typed: a web address, an e-mail address or a bare name. Only a leading "www." is dropped,
// because any other part can belong to somebody else.
export function domainOf(typed) {
  let s = String(typed).trim();
  // "company.com@other.example" is an address at other.example made to look like company.com, so it is refused.
  if (/^[^\s/@:?#\\]+@[^\s/@]+$/.test(s) && !/\.(com|org|net|edu|gov|eu)@/i.test(s)) s = s.slice(s.indexOf("@") + 1);
  if (!s || /\s|[#?\\]@/.test(s)) throw new Error("type one web address, such as company.com");
  let host;
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : `https://${s}`);
    if (u.username || u.password) throw new Error("a name before the address");
    host = u.hostname;
  } catch { throw new Error("this is not a web address. Type it as company.com"); }
  host = host.replace(/\.$/, "").replace(/^www\.(?=.+\.)/, "");
  const labels = host.split(".");
  if (labels.length < 2 || !labels.every((l) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l)) || !/[a-z]/.test(labels.at(-1)) || host.length > 230) {
    throw new Error("this is not a company's web address. Type it as company.com");
  }
  return host;
}

// One resolver's TXT records at a name. No such name, or none of this type, is an empty list. Anything short of a full
// answer is an error, because "not listed" must never stand for "not asked".
export async function txtAt(name, [host, address]) {
  const r = await fetch(address(name), { headers: { Accept: "application/dns-json" }, cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer", signal: AbortSignal.timeout(15000) });
  const said = r.ok ? await r.json() : null;
  if (!said || ![0, 3].includes(said.Status) || said.TC === true || !(said.Answer === undefined || Array.isArray(said.Answer))) {
    throw new Error(`${host} gave no full answer${said && Number.isInteger(said.Status) ? ` (DNS status ${said.Status})` : ` (HTTP ${r.status})`}`);
  }
  // A long record comes as several quoted strings, which stand for one (RFC 7208, section 3.3 has the same rule).
  return (said.Answer || []).filter((a) => a && a.type === 16 && typeof a.data === "string")
    .map((a) => (/^"/.test(a.data) ? [...a.data.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]).join("") : a.data));
}
export function keysIn(records) {
  const ours = records.filter((r) => /^\s*ledger-key\s*=/i.test(r)).map((r) => r.trim().slice("ledger-key=".length));
  return { keys: [...new Set(ours.filter((k) => DID.test(k)))], unread: ours.filter((k) => !DID.test(k)).length };
}

// What the address says of one key: listed, other (it lists keys, not this one), none, disagree, or unasked.
export async function listedAt(domain, did, ask = txtAt) {
  const got = await Promise.allSettled(RESOLVERS.map((r) => ask(`${PREFIX}.${domain}`, r)));
  const failed = got.filter((g) => g.status === "rejected").map((g) => String(g.reason && g.reason.message || g.reason));
  if (failed.length) return { outcome: "unasked", why: failed.join("; ") };
  const seen = got.map((g) => keysIn(g.value));
  const has = seen.map((s) => s.keys.includes(did));
  if (has.every(Boolean)) return { outcome: "listed" };
  if (has.some(Boolean)) return { outcome: "disagree", with: RESOLVERS[has.indexOf(true)][0], without: RESOLVERS[has.indexOf(false)][0] };
  const others = Math.max(...seen.map((s) => s.keys.length)), unread = Math.max(...seen.map((s) => s.unread));
  return { outcome: others ? "other" : "none", others, unread };
}

// The answer in words: whether it is no cause for a look, one word, and what it means. A listed key is not yet a yes: the
// Ledger has to have made it too, and `doubt` is what it says when it did not.
const keys = (n) => (n === 1 ? "1 key" : `${n} keys`);
export function answerFor(domain, found) {
  const own = "Ask the company, by a way of reaching it that you already have, whether this key is its own.";
  if (found.outcome === "unasked") return [false, "Not checked.", `What ${domain} lists could not be asked: ${found.why}. This says nothing about the certificate. Try again.`];
  if (found.outcome === "disagree") return [false, "Not settled.", `${found.with} shows this key at ${domain} and ${found.without} does not. A record added or taken away in the last hours can do that. Try again later.`];
  if (found.outcome === "other") return [false, "Not this key.", `${domain} lists ${keys(found.others)}, and this certificate's is not among them. The company may have forgotten to add it, or taken it away because the key leaked, or the certificate may not be its own. ${own}`];
  if (found.outcome === "none") return [true, "Not listed.", `${domain} lists no key${found.unread ? " that can be read, though it has a record meant for one" : ""}. A company has to add one itself, so this says nothing for or against the certificate. ${own}`];
  return [true, "Yes.", `${domain} lists this key, and the Ledger made it. So whoever controls ${domain} today says that this certificate's key is its own. The key itself does not confirm this: an address could list another company's key. Nor does it show who that is in law, or who wrote the text.`];
}

// A funder's own list, pasted from a spreadsheet: one line for each certificate, its file name and the company's address.
// `names` are the files as the page shows them. A line that could mean two files is given back, never guessed.
const bare = (name) => name.trim().replace(/^"([^]*)"$/, "$1").replaceAll('""', '"').trim().toLowerCase();
const parts = (name) => name.replaceAll("\\", "/").replace(/\.(pdf|json)$/, "").split("/").filter((x) => x && x !== ".");
// The files a name can mean: the one of that very name, or those whose path it ends, whole folders only. A folder that the
// table does not show is no match, because the file could be another applicant's.
function meant(name, all) {
  const exact = all.filter((n) => n.full === name), p = parts(name);
  if (exact.length) return exact;
  return !p.length ? [] : all.filter((n) => {
    const [short, long] = p.length <= n.parts.length ? [p, n.parts] : [n.parts, p];
    return (p.length === 1 || n.parts.length > 1) && short.every((x, i) => x === long[long.length - short.length + i]);
  });
}
export function readList(text, names) {
  const found = new Map(), wrong = [];
  const all = names.map((n, at) => ({ at, full: bare(n), parts: parts(bare(n)) }));
  for (const [i, raw] of String(text).split(/\r\n|\r|\n/).entries()) {
    const line = raw.replace(/[\s;,]+$/, ""), say = (why) => wrong.push({ line: i + 1, why }); // empty columns at the end say nothing
    if (!line.trim() || meant(bare(line), all).length) continue; // a file without an address yet, whatever its name holds
    const cut = line.includes("\t") ? line.lastIndexOf("\t") : Math.max(line.lastIndexOf(";"), line.lastIndexOf(","));
    if (cut < 0) { say("names no certificate in this table, or has no comma or tab between the file and the address"); continue; }
    const name = bare(line.slice(0, cut)), typed = line.slice(cut + 1).trim().replace(/^"(.*)"$/, "$1").trim();
    if (/\.(pdf|json|sig)$/i.test(typed)) { say("ends with a file's name and not a web address"); continue; }
    const hits = meant(name, all);
    if (!hits.length) { say("names no certificate in this table"); continue; }
    if (hits.length > 1) { say("could mean several files of the same name. Write the name as the table shows it, or check one of them alone"); continue; }
    let domain;
    try { domain = domainOf(typed); } catch (e) { say(e.message); continue; }
    const before = found.get(hits[0].at);
    if (before !== undefined && before !== domain) { say("gives a file a second address. Neither was asked"); found.set(hits[0].at, null); continue; }
    if (before === undefined) found.set(hits[0].at, domain);
  }
  return { found: new Map([...found].filter(([, d]) => d)), wrong };
}
