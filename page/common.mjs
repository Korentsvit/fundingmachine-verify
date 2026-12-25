// What the two pages share (docs/HOSTED_PAGE.md): requests, hashing, the verifier under Pyodide, block headers from
// the two explorers, and how a verdict's checks are written out. Nothing here opens a connection by itself.
export const EXPLORERS = ["https://mempool.space", "https://blockstream.info"];
export const $ = (id) => document.getElementById(id);

export const el = (tag, attrs = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v; else if (k === "text") e.textContent = v; else e.setAttribute(k, v);
  }
  for (const k of kids) e.append(k);
  return e;
};

export const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
export const sha256 = async (bytes) => hex(await crypto.subtle.digest("SHA-256", bytes));
export const b64 = (bytes) => {
  let s = "";
  const u = new Uint8Array(bytes);
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
  return btoa(s);
};

// A file name as a shell takes it, for the command lines the pages print.
export const quote = (name) => (/^[A-Za-z0-9._-]+$/.test(name) ? name : `'${name.replace(/'/g, "'\\''")}'`);

// Asks again after half a second, then twice as long each time: 1.5 seconds for three tries, 15.5 for six. An answer that
// says the request itself is wrong is taken at once.
export async function get(url, { allow404 = false, tries = 3 } = {}) {
  let last;
  for (let i = 0; i < tries; i++) {
    if (i) await new Promise((ok) => setTimeout(ok, 500 * 2 ** (i - 1)));
    try {
      const r = await fetch(url, { credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer" });
      if (r.status === 404 && allow404) return null;
      if (r.ok) return await r.arrayBuffer();
      last = new Error(`${url}: HTTP ${r.status}`);
      if (r.status >= 400 && r.status < 500 && r.status !== 408 && r.status !== 429) break;
    } catch (e) {
      last = e;
    }
  }
  throw Object.assign(last, { source: new URL(url, location.href).host }); // who did not answer: no finding about a record
}

// The build: site.json, written by tools/build_page.py.
export const site = JSON.parse(new TextDecoder().decode(await get("site.json")));

// The verifier: Pyodide, cryptography and the fm-verify wheel, every file from this site's own origin, with the
// SHA-256 of the wheel that was loaded.
export async function loadVerifier() {
  const { loadPyodide } = await import("./pyodide.mjs");
  const py = await loadPyodide({ indexURL: new URL(".", import.meta.url).href });
  await py.loadPackage(["cryptography"]);
  const wheel = await get(site.wheel.file);
  const wheelHash = await sha256(wheel);
  py.unpackArchive(wheel, "wheel");
  py.runPython("from fmverify.api import verify, verify_json, bitcoin_heights\nimport json");
  return { py, wheelHash };
}

export function verify(py, request) {
  py.globals.set("REQUEST", JSON.stringify(request));
  return JSON.parse(py.runPython("verify_json(REQUEST)"));
}

// The same with the request's `files` given as a Map of bytes. The public mirror is over 100 MB, more than one JSON
// string can carry into Python, so each file crosses on its own.
export function verifyFiles(py, request, files) {
  py.runPython("import base64\nFILES = {}\ndef page_file(path, data):\n    FILES[path] = base64.b64encode(data.to_bytes()).decode('ascii')");
  const put = py.globals.get("page_file");
  for (const [path, data] of files) put(path, new Uint8Array(data));
  put.destroy();
  py.globals.set("REQUEST", JSON.stringify(request));
  try { return JSON.parse(py.runPython("json.dumps(verify({**json.loads(REQUEST), 'files': FILES}), ensure_ascii=False)")); }
  finally { py.runPython("FILES = {}"); }
}

export function bitcoinHeights(py, proofs) {
  py.globals.set("PROOFS", JSON.stringify(proofs));
  const hs = JSON.parse(py.runPython("json.dumps(bitcoin_heights(json.loads(PROOFS)))"));
  if (hs.error) throw new Error(hs.error);
  return hs.heights;
}

export async function headersFrom(origin, heights) {
  const lines = [`# Bitcoin block headers fetched ${new Date().toISOString()} by this page from ${origin}/api`];
  for (const h of heights) {
    const hash = new TextDecoder().decode(await get(`${origin}/api/block-height/${h}`)).trim();
    if (!/^[0-9a-f]{64}$/.test(hash)) throw new Error(`${origin}: height ${h} answered ${hash.slice(0, 80)}`);
    const header = new TextDecoder().decode(await get(`${origin}/api/block/${hash}/header`)).trim();
    if (!/^[0-9a-f]{160}$/.test(header)) throw new Error(`${origin}: block ${hash} answered a header of the wrong shape`);
    lines.push(`# ${h}: block ${hash}`, `${h} ${header}`);
  }
  return lines.join("\n") + "\n";
}

export const blockHash = async (headerHex) => {
  const bytes = new Uint8Array(headerHex.match(/../g).map((x) => parseInt(x, 16)));
  const once = await crypto.subtle.digest("SHA-256", bytes);
  return hex(await crypto.subtle.digest("SHA-256", once)).match(/../g).reverse().join("");
};

// The Bitcoin headers for the heights the proofs name, from the source the reader chose: `mode` is "both", one
// explorer's origin, or "file" with the reader's own file. The page never chooses between two answers itself.
export async function gatherHeaders(mode, heights, file, log) {
  const headers = [];
  const headerFiles = [];
  let headerNote;
  let headerArgs;
  if (mode === "file") {
    if (!file) throw new Error("choose a headers file, or fetch the headers");
    headers.push({ kind: "sparse", text: await file.text(), name: file.name });
    headerNote = `From the file you gave, ${file.name}.`;
    headerArgs = `--headers ${quote(file.name)}`;
  } else {
    const origins = mode === "both" ? EXPLORERS : [mode];
    for (const o of origins) {
      log(`Fetching ${heights.length} ${heights.length === 1 ? "header" : "headers"} from ${o}.`);
      const host = new URL(o).host;
      const text = await headersFrom(o, heights).catch((e) => {
        throw Object.assign(new Error(`${host} did not give the Bitcoin ${heights.length === 1 ? "block" : "blocks"} asked for (${String(e && e.message || e)})`), { source: host });
      });
      headers.push({ kind: "sparse", text, name: `${host}, fetched by this page` });
      headerFiles.push([`headers-${host}.txt`, text]);
    }
    headerNote = origins.length === 2
      ? "Fetched from mempool.space and from blockstream.info. Both answers were given to the verifier, which compares them: a header the two disagree on makes the verdict invalid. The verdict relies on these explorers for which block is at each height."
      : `Fetched from ${new URL(origins[0]).host} alone, trusted outright: nothing compared its answers.`;
    headerArgs = headerFiles.map(([n]) => `--headers ${n}`).join(" ");
  }
  const headerRows = [];
  const seen = new Map();
  for (const h of headers) for (const line of h.text.split("\n")) {
    const m = line.match(/^(\d+)\s+([0-9a-fA-F]{160})\s*$/);
    if (m && !seen.has(m[1])) seen.set(m[1], m[2].toLowerCase());
  }
  for (const [height, header] of [...seen.entries()].sort((a, b) => a[0] - b[0])) headerRows.push({ height, header, hash: await blockHash(header) });
  return { headers, headerFiles, headerNote, headerArgs, headerRows };
}

// A check that could not be made, because something it rests on was not to be had. Nothing failed. The verifier calls a
// proof of the time optional once another one holds, so those count by their name; a Bitcoin proof only where it names a
// block (`heights`), since one still waiting for its block has nothing to check yet.
export const unmade = (c, heights) => c.status === "not_checked"
  && (/\.opentimestamps$/.test(c.id) ? heights.length > 0 : /\.rfc3161\.\d+$/.test(c.id) || c.required !== false);
// Bitcoin fixes a certificate's time only where its proof held and the block it names was found at its height.
export const inBitcoin = (v) => v.checks.some((c) => /\.opentimestamps$/.test(c.id) && c.status === "pass") && !v.checks.some((c) => /\.bitcoin_block$/.test(c.id) && c.status !== "pass");
// Evidence of the time from outside the issuer that the certificate carries and that could not be checked.
export const timeUnmade = (v, heights) => v.checks.some((c) => /\.(opentimestamps|bitcoin_block|rfc3161\.\d+)$/.test(c.id) && unmade(c, heights));
export const STATUS_WORDS = { pass: "pass", fail: "fail", warn: "warning", not_checked: "not checked", info: "information" };

export function checkList(checks) {
  const wrap = el("div");
  for (const c of checks) {
    const d = el("details");
    if (c.status === "fail" || c.status === "warn") d.open = true;
    d.append(el("summary", {}, el("span", { class: `status ${c.status}`, text: STATUS_WORDS[c.status] || c.status }),
      el("span", { text: ` ${c.id}: ${c.summary}` })));
    if ((c.reasons || []).length) d.append(el("ul", {}, ...c.reasons.map((r) => el("li", { text: r }))));
    wrap.append(d);
  }
  return wrap;
}

export function listSection(title, items) {
  return [el("h3", { text: title }), el("ul", {}, ...items.map((t) => el("li", { text: t })))];
}

export function headerTable(headerRows) {
  const tb = el("tbody");
  for (const row of headerRows) tb.append(el("tr", {}, el("td", { class: "mono", text: String(row.height) }),
    el("td", { class: "mono", text: row.hash }), el("td", { class: "mono", text: row.header })));
  return el("div", { class: "scroll" }, el("table", { class: "table" }, el("thead", {}, el("tr", {}, el("th", { text: "Height" }),
    el("th", { text: "Block" }), el("th", { text: "Header" }))), tb));
}

export function download(name, text, type) {
  return el("a", { href: URL.createObjectURL(new Blob([text], { type })), download: name, text: name });
}

export function reportFrame(html) {
  const f = el("iframe", { sandbox: "", title: "The verifier's report" });
  f.srcdoc = html;
  return f;
}

export function couldNotCheck(answer) {
  const box = el("div", { class: "err" }, el("strong", { text: "Could not check" }), el("p", { text: answer.error }));
  if (answer.internal) box.append(el("p", {}, el("span", { text: "This is a fault in the verifier, not a verdict. Please report it: " }),
    el("a", { href: "https://github.com/Korentsvit/fundingmachine-verify/blob/main/docs/SECURITY_NOTE.md", text: "SECURITY_NOTE.md, Reporting a problem" })));
  return box;
}

// What this site was built from; `wheelHash` once the verifier has loaded.
export function showBuild(t, wheelHash) {
  t.replaceChildren();
  const fm = site.fmverify;
  const rows = [
    ["fm-verify", fm.release ? `${fm.version}, the release tagged ${fm.tag} (${fm.release}), commit ${fm.commit}`
      : `${fm.version}${fm.tag ? `, tag ${fm.tag}` : ", not a tagged release"}, built from ` +
        (fm.changed ? `a checkout with changes, on commit ${fm.commit}` : `commit ${fm.commit}`)],
    ["Its wheel", `${site.wheel.file}, SHA-256 ${site.wheel.sha256}` + (wheelHash ? (wheelHash === site.wheel.sha256 ? " (this page hashed what it loaded: the same)" : ` (what this page loaded hashes to ${wheelHash}: NOT the same)`) : "")],
    ["Pyodide", `${site.pyodide.version}, with cryptography ${site.pyodide.cryptography}`],
  ];
  const dl = el("dl");
  for (const [k, v] of rows) dl.append(el("dt", { text: k }), el("dd", { class: "mono", text: v }));
  t.append(dl, el("p", { text: (fm.release ? "This is the release's own wheel. Anyone can download it from the release, or rebuild it " +
    "from the tag with tools/build_release.py, and compare its SHA-256; " : "Anyone can rebuild the wheel from the commit with " +
    "tools/build_release.py and compare its SHA-256; ") + "the hash shown comes from the same host as the page, so the " +
    "independent checks are that rebuild and the command line. NOTICE, beside this page, gives every third-party file it " +
    "serves with its licence." }));
  t.append(el("h3", { text: "The roots this page ships" }), el("p", { text: "Chosen by this page, not by you; you can use PEM files of your own instead." }));
  const ul = el("ul");
  for (const r of site.roots) ul.append(el("li", {}, el("span", { text: `${r.name}: from ` }), el("code", { text: r.url }),
    el("span", { text: `, SHA-256 (pinned ${r.pinned}) ` }), el("code", { text: r.sha256 })));
  t.append(ul);
}

export async function shippedRoots() {
  return new TextDecoder().decode(await get(site.roots_file));
}

export const installLine = () => (site.fmverify.release
  ? `python -m pip install "${site.wheel.url}#sha256=${site.wheel.sha256}"   # the release's wheel; pip refuses other bytes`
  : `python -m pip install ./fundingmachine-verify   # a checkout of the verifier at commit ${site.fmverify.commit}`);
