// Runs the certificate page (page/index.html, built by tools/build_page.py) in a real browser, served with the Content
// Security Policy the build wrote: a reader's own path through it on the two public record certificates and the
// fixtures, the hand-over from the Ledger's page, the timeline, and then every conformance case of docs/HOSTED_PAGE.md
// section 12.6 through the verifier the page loaded. With playwright-core installed:
//
//   node certificate.mjs SITE REPO [chrome executable]
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { chromium } from "playwright-core";
import { TWO_TEXTS, docx } from "./docx.mjs";
import { answerExplorers, headersOf, serve } from "./site.mjs";

const [site, repo, chrome] = process.argv.slice(2);
const { server, origin } = await serve(site);
const real = join(repo, "verdicts", "certificates", "2026-10-17T2110Z");
const heights = headersOf(join(real, "headers.txt"), join(repo, "verdicts", "certificates", "2026-10-17T2305Z", "headers.txt"));
const fixture = (...p) => join(repo, "fixtures", ...p);
const timeline = JSON.parse(readFileSync(join(site, "anchors.json"), "utf8"));
const older = (have, since) => { const [a, b] = [have, since].map((x) => x.split(".").map(Number)); const i = [0, 1, 2].find((k) => a[k] !== b[k]); return i !== undefined && a[i] < b[i]; };
const file = (name, buffer) => ({ name, mimeType: "application/octet-stream", buffer });
const real_json = readFileSync(join(real, "certificate.json"));
const real_sig = file("certificate.sig", readFileSync(join(real, "certificate.sig")));

const browser = await chromium.launch(chrome ? { executablePath: chrome } : { channel: "chrome" });
let failed = 0;
function watch(page, refused) {
  page.on("console", (m) => { if (/Content Security Policy|Refused to/i.test(m.text())) refused.push(`policy: ${m.text().slice(0, 200)}`); });
  page.on("pageerror", (e) => refused.push(`page error: ${String(e).slice(0, 200)}`));
}
const ready = (page) => page.waitForFunction(() => document.getElementById("go").textContent === "Check"
  && document.querySelector("#plot svg"), null, { timeout: 180000 });
async function check(page) {
  await page.click("#go");
  await page.waitForFunction(() => window.VERDICT, null, { timeout: 120000 });
  return page.evaluate(() => ({ v: window.VERDICT, text: document.getElementById("result").innerText,
    steps: [...document.querySelectorAll(".steps > li")].map((li) => li.className),
    frame: !!document.querySelector("#result iframe[sandbox='']") }));
}
async function run(name, act, { alter = {}, viewport, query = "" } = {}) {
  const context = await browser.newContext(viewport ? { viewport } : {});
  const page = await context.newPage();
  const problems = [];
  const asked = new Set();
  const want = (ok, text) => { if (!ok) problems.push(text); };
  watch(page, problems);
  page.on("request", (r) => { const u = new URL(r.url()); if (/^https?:$/.test(u.protocol) && u.origin !== origin) asked.add(u.host); });
  await answerExplorers(page, heights, asked, alter);
  try {
    await page.goto(`${origin}/${query}`);
    await act({ page, context, want, asked });
  } catch (e) { problems.push(String(e).slice(0, 400)); }
  await context.close();
  failed += problems.length;
  console.log(problems.length ? `FAIL ${name}\n  ${problems.join("\n  ")}` : `ok   ${name}`);
}
const ALL = "none holds holds holds holds holds none";

await run("the public example, as a visitor checks it", async ({ page, want, asked }) => {
  await ready(page);
  want(asked.size === 0, `asked ${[...asked]} before the reader pressed Check`);
  await page.click("#example");
  await page.waitForSelector("#given-certificate:not([hidden])");
  const r = await check(page);
  want(r.v.outcome === "valid", `outcome ${r.v.outcome || r.v.error}, expected valid`);
  want(r.steps.join(" ") === ALL, `steps ${r.steps.join(" ")}, expected ${ALL}`);
  for (const s of ["Valid", "Relied on", "Does not establish", "it does not detect AI", "Compare it with a key", "fm-verify record-certificate certificate.pdf"]) {
    want(r.text.includes(s), `the result does not say: ${s}`);
  }
  want(r.frame, "no sandboxed report frame");
  want([...asked].sort().join() === "blockstream.info,mempool.space", `asked ${[...asked]}`);
  want((await page.textContent("#fig-read")).startsWith("The certificate you checked rests on this anchor. The hour that closed at 17 Oct 2026, 19:00 UTC"), "its anchor is not marked in the ring");
});
await run("the JSON form with its signature", async ({ page, want }) => {
  await ready(page);
  await page.setInputFiles("#certificate", file("certificate.json", real_json));
  let r = await check(page);
  want(/Add certificate\.sig/.test(r.v.error || "") && r.text.includes("Could not check"), "a missing signature file is not asked for");
  await page.setInputFiles("#signature", real_sig);
  r = await check(page);
  want(r.v.outcome === "valid", `outcome ${r.v.outcome || r.v.error}, expected valid`);
});
await run("one figure changed after signing: invalid, at the signature", async ({ page, want }) => {
  const changed = real_json.toString("utf8").replace('"events":26', '"events":27');
  want(changed !== real_json.toString("utf8"), "nothing was changed");
  await ready(page);
  await page.setInputFiles("#certificate", file("certificate.json", Buffer.from(changed)));
  await page.setInputFiles("#signature", real_sig);
  const r = await check(page);
  want(r.v.outcome === "invalid", `outcome ${r.v.outcome || r.v.error}, expected invalid`);
  want(r.steps[1] === "fails" && r.text.includes("This link does not hold"), `steps ${r.steps.join(" ")}`);
});
await run("one explorer gives another block's header: invalid", async ({ page, want }) => {
  await ready(page);
  await page.click("#example");
  await page.waitForSelector("#given-certificate:not([hidden])");
  const r = await check(page);
  want(r.v.outcome === "invalid" && r.steps[5] === "fails", `outcome ${r.v.outcome || r.v.error}, steps ${r.steps.join(" ")}`);
}, { alter: { headerHost: "blockstream.info", headerHeight: "971901" } });
await run("a certificate with no root yet: valid, and plain that nothing outside dates it; then another document", async ({ page, want, asked }) => {
  await ready(page);
  await page.setInputFiles("#certificate", fixture("certificate", "valid-no-root-yet", "certificate.json"));
  await page.setInputFiles("#document", fixture("certificate", "valid-no-root-yet", "exported.txt"));
  let r = await check(page);
  want(r.v.outcome === "valid", `outcome ${r.v.outcome || r.v.error}, expected valid`);
  want(r.text.includes("Nothing outside the issuer fixes this certificate's time yet"), "it does not say that nothing outside dates it");
  want(r.steps.join(" ") === "holds holds none none none none none", `steps ${r.steps.join(" ")}`);
  want(asked.size === 0, `asked ${[...asked]} for a certificate that names no block`);
  await page.setInputFiles("#document", file("another.txt", Buffer.from("another document")));
  r = await check(page);
  want(r.v.outcome === "invalid" && r.steps[0] === "fails", `another document: ${r.v.outcome || r.v.error}, steps ${r.steps.join(" ")}`);
});
// The figure's line passes the middle exactly where the table says what fixes the file's time.
const flowAgrees = async (page, want) => {
  const rows = await page.evaluate(() => window.RESULTS.map((r, i) => [r.time ? 2 : 1, (document.querySelector(`#flow [data-file="${i}"]`)?.getAttribute("d").match(/C/g) || []).length]));
  want(rows.length > 0 && rows.every(([said, drawn]) => said === drawn), `the figure and the table differ on what fixes the time: ${JSON.stringify(rows)}`);
};
// Whether the pinned release reads a map: the page offers the file, inside its closed list of more files, only then.
const readsMap = (page) => page.evaluate(() => !document.getElementById("drop-authorship").hidden);
const map_case = (...p) => fixture("certificate", "authorship-map-valid", ...p);
await run("the authorship map: every part of the text marked, on a build that reads it", async ({ page, want }) => {
  await ready(page);
  const reads = await readsMap(page);
  await page.setInputFiles("#certificate", map_case("certificate.json"));
  await page.setInputFiles("#document", map_case("exported.txt"));
  await page.setInputFiles("#authorship", map_case("authorship.json"));
  let r = await check(page);
  if (!reads) { // the pinned release is older: the page must say that the map was not checked, and mark nothing
    want((await page.textContent("#log")).includes("was not checked"), "an older verifier, and the page does not say the map was not checked");
    want(await page.locator("#result .words").count() === 0, "an older verifier, and the text is marked");
    return;
  }
  want(await page.locator("#result .whose").count() === 2, "the page does not say twice that anyone can make a key: beside the outcome and above the marks");
  want(r.v.outcome === "valid" && r.steps[7] === "holds", `outcome ${r.v.outcome || r.v.error}, steps ${r.steps.join(" ")}`);
  const amap = JSON.parse(readFileSync(map_case("authorship.json"), "utf8"));
  const shown = await page.evaluate(() => ({ lines: [...document.querySelectorAll("#result .words p")].map((p) => p.textContent),
    parts: [...document.querySelectorAll("#result .words mark")].map((m) => [m.className, [...m.textContent].length]),
    wide: document.documentElement.scrollWidth }));
  want(JSON.stringify(shown.parts) === JSON.stringify(amap.statements.flatMap((x) => x.runs.map((q) => [q.origin, q.length]))), "the marks are not the map's runs");
  want(shown.lines.join("\n") === readFileSync(map_case("exported.txt"), "utf8"), "the marked text is not the document");
  want(shown.wide <= 390, `the page is ${shown.wide} pixels wide`);
  await page.setInputFiles("#authorship", fixture("certificate", "authorship-map-altered", "authorship.json"));
  r = await check(page);
  want(r.v.outcome === "invalid" && r.steps[7] === "fails", `an altered map: ${r.v.outcome}, steps ${r.steps.join(" ")}`);
  want(await page.locator("#result .words").count() === 0, "an altered map, and the text is marked");
}, { viewport: { width: 390, height: 844 } });
await run("is it the Ledger's key: asked only on the button, for this key alone, and any trouble says nothing about the key", async ({ page, context, want, asked }) => {
  const LEDGER = "fundingmachine-ledger.vercel.app";
  let answer;
  const seen = [];
  await context.route(`https://${LEDGER}/**`, (route) => { seen.push(route.request().url()); return answer(route); });
  const say = (status, body) => (route) => route.fulfill({ status, contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: JSON.stringify(body) });
  const key = (did, more) => ({ contract: "ledger-keys/v0", statement: "s", key: { did, key_id: "0".repeat(64), until: null, ...more } });
  await ready(page);
  await page.setInputFiles("#certificate", map_case("certificate.json"));
  await page.setInputFiles("#document", map_case("exported.txt"));
  want((await check(page)).v.outcome === "valid", "not valid");
  await page.setInputFiles("#received", map_case("exported.txt"));
  await page.waitForFunction(() => window.COMPARED, null, { timeout: 60000 });
  want(!asked.has(LEDGER), "the Ledger was asked before the reader pressed the button");
  const { validFrom, issuer: { id: did } } = JSON.parse(readFileSync(map_case("certificate.json"), "utf8"));
  const before = new Date(new Date(validFrom) - 60000).toISOString();
  const leaked = { status: "compromised", until: "2026-11-01T00:00:00.000Z", compromised_at: "2026-11-02T10:30:00.000Z" };
  for (const [what, how, expected] of [
    ["active", say(200, key(did, { status: "active" })), "Yes. The Ledger made this key and signs with it today."],
    ["retired", say(200, key(did, { status: "retired", until: "2026-11-01T00:00:00.000Z" })), "nothing outside the issuer shows that this record existed before then"],
    ["retired before this certificate was issued", say(200, key(did, { status: "retired", until: before })), "Take care. The Ledger made this key and stopped signing with it on"],
    ["retired, with no time", say(200, key(did, { status: "retired" })), "Not checked."],
    ["compromised", say(200, key(did, leaked)), "Take care. The Ledger made this key, and the key leaked. The Ledger recorded the leak on 2026-11-02 10:30 UTC"],
    ["unknown", say(404, { error: { code: "key_unknown", message: "m" } }), "No. The Ledger did not make this key"],
    ["another 404", say(404, { error: { code: "not_found", message: "m" } }), "Not checked."],
    ["another key", say(200, key("did:key:z6MkOther", { status: "active" })), "Not checked."],
    ["another contract", say(200, { ...key(did, { status: "active" }), contract: "ledger-keys/v9" }), "Not checked."],
    ["a server error", say(500, { error: { code: "internal" } }), "Not checked."],
    ["not JSON", (route) => route.fulfill({ status: 404, headers: { "access-control-allow-origin": "*" }, body: "<p>none" }), "Not checked."],
    ["no answer", (route) => route.abort(), "Not checked."],
  ]) {
    answer = how;
    await page.click("#ask-key");
    await page.waitForFunction(() => !document.getElementById("ask-key").disabled, null, { timeout: 30000 });
    const text = await page.textContent("#key-answer");
    want(text.includes(expected), `${what}: ${text}`);
    // The comparison below the verdict opens with what the Ledger said about the key.
    if (expected !== "Not checked.") {
      const good = what === "active", lead = await page.evaluate(() => { const p = document.querySelector("#comparison .lead"); return p.hidden ? "" : p.textContent; });
      want(good ? lead === "" : /The certificate itself is not confirmed/.test(lead), `${what}, and the comparison opens: ${lead}`);
    }
    want(expected !== "Not checked." || text.includes("says nothing about the key"), `${what}: ${text}`);
  }
  want(seen.length === 12 && seen.every((u) => u === `https://${LEDGER}/api/keys?did=${encodeURIComponent(did)}`), `asked ${seen[0]}`);
  want((await page.evaluate(() => window.VERDICT.outcome)) === "valid", "the answer changed the verdict");
  await page.click("#example");
  await check(page);
  answer = say(404, { error: { code: "key_unknown" } });
  await page.click("#ask-key");
  await page.waitForFunction(() => /No\./.test(document.getElementById("key-answer").textContent), null, { timeout: 30000 });
  want(/did=did%3Akey%3Az6Mk/.test(seen.at(-1)), `a record certificate's key was asked for as ${seen.at(-1)}`);
  const ours = decodeURIComponent(seen.at(-1).split("did=")[1]);
  answer = say(200, key(ours, { status: "retired", until: "2026-11-01T00:00:00.000Z" })); // anchored on 17 October, while it signed
  await page.click("#ask-key");
  await page.waitForFunction(() => /^Yes\./.test(document.getElementById("key-answer").textContent), null, { timeout: 30000 });
  answer = say(200, key(ours, { status: "retired", until: "2026-10-16T00:00:00.000Z" })); // stopped a day and more before that
  await page.click("#ask-key");
  await page.waitForFunction(() => /the first proof from outside is later, from 2026-10-17 19:12 UTC/.test(document.getElementById("key-answer").textContent), null, { timeout: 30000 });
  answer = say(200, key(ours, { status: "retired", until: "2026-01-01T00:00:00.000Z" }));
  await page.click("#ask-key");
  await page.waitForFunction(() => /says it was issued on 20.*after that/.test(document.getElementById("key-answer").textContent), null, { timeout: 30000 });
});
// A certificate whose signing key was replaced after its hour. Pages pinned before 0.6.0 cannot read one, and say so.
await run("a replaced signing key: the issuer's key and each earlier one asked about, the issuer's first", async ({ page, want, context }) => {
  const at = (name) => fixture("certificate", "cert-v0.3-not-anchored-yet", name), LEDGER = "fundingmachine-ledger.vercel.app";
  const cert = JSON.parse(readFileSync(at("certificate.json"), "utf8")), did = cert.issuer.id;
  const seen = [];
  let answers = {};
  await context.route(`https://${LEDGER}/**`, (route) => {
    const q = new URL(route.request().url()).searchParams.get("did");
    seen.push(q);
    const k = q === did ? { status: "active", until: null } : answers[seen.length - 1] || { status: "retired", until: "2026-10-16T09:08:00.000Z" };
    const none = q === did && answers.unknown;
    return route.fulfill({ status: none ? 404 : 200, contentType: "application/json", headers: { "access-control-allow-origin": "*" },
      body: JSON.stringify(none ? { error: { code: "key_unknown" } } : { contract: "ledger-keys/v0", key: { did: q, ...k } }) });
  });
  await ready(page);
  await page.setInputFiles("#certificate", at("certificate.json"));
  const { v, text } = await check(page);
  if (!v.checks.some((c) => c.id === "certificate.key_handover")) { want(v.outcome !== "valid", "an unread version is valid"); return; }
  want(v.outcome === "valid" && /has replaced its key since/.test(text), `${v.outcome}: ${text.slice(0, 600)}`);
  const ask = async (how) => {
    answers = how; seen.length = 0;
    await page.click("#ask-key");
    await page.waitForFunction(() => !document.getElementById("ask-key").disabled, null, { timeout: 30000 });
    return page.textContent("#key-answer");
  };
  let said = await ask({});
  want(seen.length === 3 && seen[0] === did && new Set(seen).size === 3, `asked ${seen}`);
  want(/^Yes\. The Ledger made this key/.test(said) && !/No\.|Take care/.test(said) && /also made the earlier key/.test(said), `all known: ${said}`);
  said = await ask({ unknown: true });
  want(/^No\. The Ledger did not make this key/.test(said) && seen.length === 1, `a forged handover: ${said}, asked ${seen.length}`);
  said = await ask({ 1: { status: "compromised", until: null, compromised_at: "2026-10-16T09:05:00.000Z" } });
  want(/^No\. An earlier key .* which does not count\./.test(said), `handed over at its leak: ${said}`);
  said = await ask({ 1: { status: "compromised", until: null, compromised_at: "2026-10-17T00:00:00.000Z" } });
  want(/^Take care\. An earlier key/.test(said) && /Yes\./.test(said), `leaked later: ${said}`);
});
await run("four files in one drop: each taken for what it is", async ({ page, want }) => {
  await ready(page);
  const drop = [["application.txt", "exported.txt"], ["authorship.json", "authorship.json"], ["certificate.json", "certificate.json"]]
    .map(([name, from]) => [name, readFileSync(map_case(from), "utf8")]);
  await page.evaluate((files) => {
    const d = new DataTransfer();
    for (const [name, text] of files) d.items.add(new File([text], name));
    document.getElementById("drop-certificate").dispatchEvent(new DragEvent("drop", { dataTransfer: d, bubbles: true, cancelable: true }));
  }, [...drop, ["events.json", JSON.stringify({ events: [] })]]);
  for (const [role, name] of [["document", "application.txt"], ["authorship", "authorship.json"], ["certificate", "certificate.json"], ["events", "events.json"]]) {
    await page.waitForFunction(([r, n]) => document.getElementById(`given-${r}`).textContent.startsWith(n), [role, name], { timeout: 5000 });
  }
  // The PDF that carries the certificate, the map and the text: one file, the same marks.
  await page.click("#clear");
  await page.evaluate((pdf) => {
    const d = new DataTransfer();
    d.items.add(new File([new Uint8Array(pdf)], "statement.pdf"));
    document.getElementById("drop-certificate").dispatchEvent(new DragEvent("drop", { dataTransfer: d, bubbles: true, cancelable: true }));
  }, [...readFileSync(fixture("certificate", "authorship-map-in-pdf", "certificate.pdf"))]);
  await page.waitForFunction(() => document.getElementById("given-certificate").textContent.startsWith("statement.pdf"), null, { timeout: 5000 });
  const r = await check(page);
  want(r.v.outcome === "valid", `the PDF: ${r.v.outcome || r.v.error}`);
  if (await readsMap(page)) want(await page.locator("#result .words mark").count() > 1, "the map in the PDF marks nothing");
  if (await readsMap(page)) want(/printed pages were not compared/.test(await page.locator("#result .steps").textContent()), "the page does not say what the PDF's text is");
  // The form Capture also prints: the PDF holds the certificate and the map, and the reader adds the text's own file.
  const without = Buffer.from(readFileSync(fixture("certificate", "authorship-map-in-pdf", "certificate.pdf"), "latin1").replaceAll("(application.txt)", "(applicatioN.txt)"), "latin1");
  await page.click("#clear");
  await page.setInputFiles("#certificate", file("statement.pdf", without));
  await page.setInputFiles("#document", map_case("exported.txt"));
  const two = await check(page);
  want(two.v.outcome === "valid", `the PDF without its text, and the text: ${two.v.outcome || two.v.error}`);
  if (await readsMap(page)) want(await page.locator("#result .words mark").count() > 1, "the PDF without its text, and the text: nothing is marked");
});
await run("the application received, against the certified text: every changed word, in this tab alone", async ({ page, want, asked }) => {
  const text = readFileSync(map_case("exported.txt"), "utf8"), lines = text.split("\n");
  const compared = async (act) => {
    if (act) { await page.evaluate(() => { window.COMPARED = undefined; }); await act(); }
    await page.waitForFunction(() => window.COMPARED, null, { timeout: 60000 });
    return page.evaluate(() => ({ ...window.COMPARED, text: document.getElementById("comparison").innerText, wide: document.documentElement.scrollWidth }));
  };
  const give = (name, bytes) => () => page.setInputFiles("#received", file(name, bytes));
  await ready(page);
  await page.setInputFiles("#certificate", map_case("certificate.json"));
  await check(page);
  want(await page.locator("#received").count() === 0 && await page.locator("#no-text").count() === 1, "no certified text was given, and the page does not ask for it");
  await page.setInputFiles("#document", map_case("exported.txt"));
  await check(page);
  let c = await compared(give("as sent.docx", docx(lines)));
  want(c.outcome === "same" && !c.doubts.length && /The same words\./.test(c.text) && /no other words were found/.test(c.text) && /These are the words the file holds\./.test(c.text), `the same text in a Word file: ${JSON.stringify(c)}`);
  want(/Whose key signed the certificate has not been checked/.test(c.text), `a comparison that does not say the key is unchecked: ${c.text}`);
  want(await page.locator("#comparison .outcome").count() === 0, "the comparison wears the verdict's frame");
  c = await compared(give("two texts.docx", docx(lines, TWO_TEXTS)));
  want(c.doubts.length === 1 && /This page cannot tell\./.test(c.text) && !/The same words\./.test(c.text), `a file Word may show otherwise: ${JSON.stringify(c)}`);
  c = await compared(give("form.docx", docx(["1. Describe your project", ...lines, "Signature"])));
  want(c.outcome === "contains" && c.count.outside === 5, `the text in a form: ${JSON.stringify(c)}`);
  const word = text.match(/[a-z]{5,}/)[0];
  c = await compared(give("altered.docx", docx(text.replace(word, "9999 <b>x</b>").split("\n"))));
  want(c.outcome === "differs" && c.text.includes(word) && c.text.includes("9999 <b>x</b>") && c.text.includes("has a figure"), `one word changed: ${JSON.stringify(c)}`);
  want(await page.locator("#comparison td b b").count() === 0, "a word in the file became markup");
  want(c.wide <= 390, `the page is ${c.wide} pixels wide`);
  await page.fill("#received-text", text.replace(/ /g, "  "));
  c = await compared(() => page.click("#compare"));
  want(c.outcome === "same" && !/the words the file holds/.test(c.text), `the text pasted: ${JSON.stringify(c)}`);
  const lead = text.split("\n").findIndex((l) => /^\p{L}/u.test(l) && !/\p{N}/u.test(l.split(/\s+/).slice(0, 4).join(" ")));
  await page.fill("#received-text", text.split("\n").map((l, i) => (i === lead ? `- ${l}` : l)).join("\n"));
  c = await compared(() => page.click("#compare"));
  want(lead >= 0 && c.outcome === "same" && /What you received alone has a dash at the start of 1 line\b/.test(c.text), `a dash left out is not named: ${JSON.stringify(c)}`);
  c = await compared(give("printed.pdf", Buffer.from("%PDF-1.7")));
  want(/cannot read the words printed in a PDF/.test(c.error), `a PDF: ${JSON.stringify(c)}`);
  want((await page.evaluate(() => window.VERDICT.outcome)) === "valid", "the comparison changed the verdict");
  // The certificate's PDF and the application itself as a Word file: the verdict is about bytes, the comparison about words.
  await page.click("#clear");
  await page.setInputFiles("#certificate", fixture("certificate", "authorship-map-in-pdf", "certificate.pdf"));
  await page.setInputFiles("#document", file("as sent.docx", docx(lines)));
  const r = await check(page);
  want(r.v.outcome === "invalid", `another file than the certified one: ${r.v.outcome || r.v.error}`);
  c = await compared();
  want(c.outcome === "same" && /not confirmed for this file/.test(c.text) && r.text.includes("the comparison below shows how the two differ"), `the PDF's own text against the Word file: ${JSON.stringify(c)}`);
  // A document that does not fit an altered certificate is never compared.
  await page.click("#clear");
  await page.setInputFiles("#certificate", fixture("certificate", "authorship-map-altered", "certificate.json"));
  await page.setInputFiles("#authorship", fixture("certificate", "authorship-map-altered", "authorship.json"));
  await page.setInputFiles("#document", map_case("exported.txt"));
  await check(page);
  want(await page.locator("#received").count() === 0, "an invalid certificate, and its text is offered as certified");
  want(asked.size === 0, `asked ${[...asked]}`);
}, { viewport: { width: 390, height: 844 } });
// Many certificates in one drop (docs/HOSTED_PAGE.md, section 14).
const readyMany = (page) => page.waitForFunction(() => document.getElementById("go").textContent === "Check", null, { timeout: 180000 });
async function checkMany(page, files) {
  await page.setInputFiles("#files", files);
  await page.click("#go");
  await page.waitForFunction(() => window.RESULTS, null, { timeout: 180000 });
  return page.evaluate(() => ({ rows: window.RESULTS, sum: (document.getElementById("sum") || {}).textContent, text: document.getElementById("result").innerText,
    cells: [...document.querySelectorAll(".found tbody tr")].map((tr) => [...tr.children].map((td) => td.textContent)), wide: document.documentElement.scrollWidth }));
}
const cert_of = (name) => readFileSync(fixture("certificate", name, "certificate.json"));
// A source that is not to be had is a check not made, never a failed one, and it hides neither what holds nor what fails.
await run("the company the reader knows: whether it lists this key at its own address, and what the Ledger adds", async ({ page, context, want, asked }) => {
  const at = (name) => join(repo, "tools", "pyodide", "page", "changed", name), did = JSON.parse(readFileSync(at("certificate.json"), "utf8")).issuer.id;
  const names = new Set(), cors = { "access-control-allow-origin": "*" }, other = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
  let dns = {}, ledger = {};
  for (const host of ["dns.google", "cloudflare-dns.com"]) await context.route(`https://${host}/**`, (route) => {
    const u = new URL(route.request().url());
    names.add(u.searchParams.get("name"));
    const got = dns[host] ?? dns.both;
    if (got === "down") return route.abort();
    return route.fulfill({ status: 200, contentType: "application/dns-json", headers: cors, body: JSON.stringify(got ? { Status: 0, Answer: got.map((k) => ({ type: 16, data: `"ledger-key=${k}"` })) } : { Status: 3 }) });
  });
  await context.route("https://fundingmachine-ledger.vercel.app/**", (route) => (ledger === "down" ? route.abort() : route.fulfill({ status: ledger.unknown ? 404 : 200, contentType: "application/json", headers: cors,
    body: JSON.stringify(ledger.unknown ? { error: { code: "key_unknown" } } : { contract: "ledger-keys/v0", key: { did, status: "active", until: null, ...ledger } }) })));
  await ready(page);
  await page.setInputFiles("#certificate", at("certificate.json"));
  const r = await check(page);
  want(r.v.outcome === "valid" && await page.inputValue("#company") === "", "the page suggests a company");
  want((await page.textContent("#your-record")).includes(`_provenance-ledger`) && (await page.textContent("#your-record")).includes(`ledger-key=${did}`), "the record to publish is not shown");
  const ask = async (typed, d, l = {}) => {
    dns = d; ledger = l;
    await page.fill("#company", typed);
    await page.press("#company", "Enter");
    await page.waitForFunction(() => !document.getElementById("ask-company").disabled && !/^Asking/.test(document.getElementById("company-answer").textContent) && document.getElementById("company-answer").textContent, null, { timeout: 30000 });
    return page.textContent("#company-answer");
  };
  want(/^Not asked\./.test(await ask("the company", {})) && ![...asked].some((h) => /dns/.test(h)), "words that are no address are asked about");
  for (const [what, d, l, expected] of [
    ["listed, and the Ledger's", { both: [did] }, {}, /^Yes\. company\.com lists this key, and the Ledger made it.*The key itself does not confirm this: an address could list another company's key\./],
    ["listed beside an earlier key", { both: [other, did] }, {}, /^Yes\./],
    ["listed, and leaked", { both: [did] }, { status: "compromised", compromised_at: "2026-11-01T00:00:00.000Z" }, /^Take care\. .*the key leaked/],
    ["listed, and not the Ledger's", { both: [did] }, { unknown: true }, /^Take care\. .*did not make this key/],
    ["listed, and the Ledger out of reach", { both: [did] }, "down", /^Not checked\. .*whether the key has leaked/],
    ["another key", { both: [other] }, {}, /^Not this key\. company\.com lists 1 key.*taken it away because the key leaked/],
    ["no record", {}, {}, /^Not listed\. .*nothing for or against/],
    ["the two differ", { "dns.google": [did], "cloudflare-dns.com": null, both: null }, {}, /^(Not settled\. dns\.google shows)/],
    ["one out of reach", { "dns.google": [did], "cloudflare-dns.com": "down" }, {}, /^Not checked\. .*nothing about the certificate/]]) {
    const said = await ask("https://www.company.com/contact", d, l);
    want(expected.test(said) && (/^Yes/.test(said) || !/Yes\./.test(said)), `${what}: ${said}`);
  }
  want([...names].join() === "_provenance-ledger.company.com", `asked for ${[...names]}`);
  want(await page.evaluate(() => window.VERDICT.outcome) === "valid", "the answer changed the verdict");
  await page.click("#clear");
  await page.setInputFiles("#certificate", file("certificate.json", Buffer.from(readFileSync(at("certificate.json"), "utf8").replace('"events": 15', '"events": 16'))));
  const bad = await check(page);
  want(bad.v.outcome === "invalid" && !(await page.$("#company")), `an altered certificate: ${bad.v.outcome}`);
});
await run("signed with a passkey: its signature is checked, what it does not show is said, and a withheld name is no fault", async ({ page, want }) => {
  const dir = join(repo, "tools", "pyodide", "page", "passkey");
  await ready(page);
  await page.setInputFiles("#certificate", join(dir, "certificate.json"));
  await page.setInputFiles("#events", join(dir, "events.json"));
  let r = await check(page);
  if (older(r.v.tool.version, "0.7.0")) { want(r.v.outcome === "indeterminate" && !(await page.$("#signing")), `an event version this release does not read: ${r.v.outcome}`); return; }
  const section = () => page.$eval("#signing", (h) => `${h.nextElementSibling.innerText} ${h.nextElementSibling.nextElementSibling.innerText}`);
  want(r.v.outcome === "valid" && /^A passkey signed it\..*checked a PIN.*does not show which person holds the passkey.*https:\/\/sign\.company\.example/s.test(await section()), await section());
  const chain = JSON.parse(readFileSync(join(dir, "events.json"), "utf8"));
  for (const [what, change, outcome] of [
    ["another file named in the sign event", (e) => { e[2].payload.exported.sha256 = "ab".repeat(32); }, "invalid"],
    ["the actor of the second event withheld", (e) => { e[1].withheld = { members: ["actor.id"], event_hash: e[2].prev_hash }; e[1].actor.id = "withheld:1"; }, "indeterminate"]]) {
    const events = structuredClone(chain.events);
    change(events);
    await page.click("#clear");
    await page.setInputFiles("#certificate", join(dir, "certificate.json"));
    await page.setInputFiles("#events", file("events.json", Buffer.from(JSON.stringify({ ...chain, events }))));
    r = await check(page);
    want(r.v.outcome === outcome && !(await page.$("#signing")), `${what}: ${r.v.outcome}`);
  }
});
await run("changed after it was signed: each change with the reason recorded, and three ways of having none", async ({ page, want }) => {
  const dir = join(repo, "tools", "pyodide", "page", "changed");
  await ready(page);
  await page.setInputFiles("#certificate", join(dir, "certificate.json"));
  await page.setInputFiles("#events", join(dir, "events.json"));
  let r = await check(page);
  const rows = await page.$$eval(".reasons tbody tr", (trs) => trs.map((t) => [...t.children].map((c) => c.innerText)));
  want(r.v.outcome === "valid" && rows.map((x) => x[0]).join() === "7,8,11,12,13,14", JSON.stringify([r.v.outcome || r.v.error, rows]));
  for (const [i, col, words] of [[0, 2, /^No reason was asked for/], [1, 1, /superseded/], [1, 2, /^No reason was asked for/], [2, 2, /nobody was asked/], [3, 2, /^Asked, and none was given/], [4, 2, /explanation exists/], [5, 2, /funder asked/]])
    want(words.test(rows[i]?.[col]), `row ${i}: ${rows[i]}`);
  await page.click("#clear");
  await page.setInputFiles("#certificate", join(dir, "certificate.json"));
  r = await check(page);
  want(r.v.outcome === "valid" && !(await page.$("#changed")), "a list of changes without the events");
  await page.click("#clear");
  const doc = JSON.parse(readFileSync(join(dir, "events.json"), "utf8"));
  // The verifier passes over what is not among the events the certificate covers, so the list must too.
  const made_up = { ...doc.events[13], seq: 999, payload: { ...doc.events[13].payload, change_reason: { code: "reviewer_request", note_hash: null } } };
  const rewritten = structuredClone(doc.events);
  rewritten[11].payload.change_reason.code = "correction";
  const amid = (...more) => [...doc.events.slice(0, 8), ...more, ...doc.events.slice(8)];
  for (const [what, events, outcome, listed] of [["a made-up event with a later number", amid(made_up), "valid", 6], ["something that is no event", amid(null), "valid", 6],
    ["a repeated number", amid(doc.events[7]), "invalid", 0], ["a reason rewritten afterwards", rewritten, "invalid", 0]]) {
    await page.setInputFiles("#certificate", join(dir, "certificate.json"));
    await page.setInputFiles("#events", file("events.json", Buffer.from(JSON.stringify({ ...doc, events }))));
    r = await check(page);
    const n = await page.$$eval(".reasons tbody tr", (trs) => trs.length);
    want(r.v.outcome === outcome && n === listed && !/999|A reviewer asked/.test(await page.$$eval(".reasons", (t) => t.map((x) => x.innerText).join())), `${what}: ${r.v.outcome || r.v.error}, ${n} listed`);
    await page.click("#clear");
  }
});
for (const down of [["blockstream.info"], ["mempool.space", "blockstream.info"]]) await run(`${down.join(" and ")} out of reach: not checked, which is not failed`, async ({ page, want }) => {
  await ready(page);
  await page.click("#example");
  await page.waitForSelector("#given-certificate:not([hidden])");
  let r = await check(page);
  want(r.v.outcome === "indeterminate" && !r.v.checks.some((c) => c.status === "fail"), `outcome ${r.v.outcome || r.v.error}`);
  want(r.steps[1] === "holds" && r.steps[5] === "part" && !r.steps.includes("fails"), `steps ${r.steps.join(" ")}`);
  want(r.text.includes("Bitcoin could not be asked.") && r.text.includes("is not a failed one") && r.text.includes("What Bitcoin says of its time could not be checked here"), "the page does not say that nothing failed");
  want(!/names no Bitcoin block yet|has not confirmed it|does not hold|fixes this certificate's time yet/.test(r.text), "the page says something of the certificate that it did not check");
  await page.click("#clear");
  await page.setInputFiles("#certificate", join(repo, "verdicts", "certificates", "2026-12-25T0302Z", "certificate.json"));
  r = await check(page);
  want(r.v.outcome === "valid" && r.steps[4] === "holds" && r.steps[5] === "unmade" && /could not be checked\. That is not a failed check/.test(r.text) && !/names no Bitcoin block yet|has not confirmed it/.test(r.text), `a ledger certificate: ${r.v.outcome || r.v.error}, ${r.steps.join(" ")}`);
  await page.click("#clear");
  await page.setInputFiles("#certificate", file("certificate.json", Buffer.from(real_json.toString("utf8").replace('"events":26', '"events":27'))));
  await page.setInputFiles("#signature", real_sig);
  r = await check(page);
  want(r.text.includes("The verdict above rests on another check, which failed.") && !r.text.includes("says nothing against the certificate"), "beside a failed check, the page speaks for the certificate");
  want(r.v.outcome === "invalid" && r.steps[1] === "fails", `altered, and an explorer down: ${r.v.outcome || r.v.error}`);
  await page.goto(`${origin}/many.html`);
  await readyMany(page);
  const m = (await checkMany(page, [file("a.pdf", readFileSync(join(site, "example-certificate.pdf")))])).rows[0];
  want(m.word === "Could not be settled" && m.time === "Time-stamping authorities", JSON.stringify(m));
  await flowAgrees(page, want); // not settled, and its time is still said: its line goes through the middle
}, { alter: { down } });
await run("a whole call in one drop: a verdict for each, and what only shows across them", async ({ page, want, asked }) => {
  await readyMany(page);
  want(asked.size === 0, `asked ${[...asked]} before the reader pressed Check`);
  await page.click("#go");
  want(/Choose the certificates first/.test(await page.textContent("#now")), "nothing chosen, and the page does not say so");
  const r = await checkMany(page, [file("01 Public.pdf", readFileSync(join(site, "example-certificate.pdf"))), file("02 record.json", real_json), file("02 record.sig", real_sig.buffer),
    file("03 no signature.json", real_json), file("04 <b>Ltd</b>.json", cert_of("authorship-map-valid")), file("05 other name.json", cert_of("authorship-map-valid")),
    file("06 altered.json", cert_of("tampered-after-signing")), file("07 other record.json", cert_of("valid-not-anchored")), file("08 same text.json", cert_of("authorship-map-text-written-otherwise")),
    file("09 plain.pdf", readFileSync(fixture("certificate", "pdf-no-attachment", "certificate.pdf"))), file("10 newer.json", cert_of("unknown-version")), file("notes.txt", Buffer.from("notes"))]);
  const word = r.rows.map((x) => `${x.name.slice(0, 2)} ${x.word}`).join("; ");
  await flowAgrees(page, want);
  want(word === "01 Valid; 02 Valid; 03 Could not be read; 04 Valid; 05 Valid; 06 Not valid; 07 Valid; 08 Valid; 09 Not a certificate; 10 Could not be settled", word);
  want(r.sum === "6 valid, 1 not valid, 1 could not be settled, 2 not read as a certificate.", r.sum);
  const row = (n) => r.rows.find((x) => x.name.startsWith(n)), flags = (n) => row(n).flags.join(" ");
  want(row("01").time === "Bitcoin" && row("02").time === "Bitcoin", `time fixed by ${row("01").time}, ${row("02").time}`);
  want(/Add the \.sig file/.test(row("03").why.join()), row("03").why.join());
  want(flags("05") === 'The same file as "04 <b>Ltd</b>.json".', `a copy: ${flags("05")}`);
  want(/very same text as "08/.test(flags("07")) && /very same text as "07/.test(flags("08")) && !/Nobody has confirmed/.test(flags("07")), `one text twice: ${flags("07")} | ${flags("08")}`);
  want(flags("01") === 'The same certificate as "02 record.json", in another form or issued again.', `one certificate as PDF and as JSON: ${flags("01")}`);
  want(!row("06").flags.length && row("06").key === undefined && !/06 altered/.test(r.rows.flatMap((x) => x.flags).join()), "an invalid certificate's words are used");
  want(r.cells[3][0] === "04 <b>Ltd</b>.json" && await page.locator(".found b").count() === 0, "a file name became markup");
  want(/57\.1% typed, 20\.5% brought in/.test(r.cells[3][4]) && r.cells[5][4] === "" && r.cells[5][2] === "", `shares ${r.cells[3][4]} | ${r.cells[5][4]}`);
  want(/notes\.txt/.test(r.text) && r.text.includes("not that the application is good, true or its author's own"), "the page does not say what it left out, or what a verdict is not");
  want([...asked].sort().join() === "blockstream.info,mempool.space", `asked ${[...asked]}`);
  await page.check("#only");
  const shown = await page.locator(".found tbody tr").count();
  want(shown === r.rows.length, `${shown} rows need a look`);
  const [got] = await Promise.all([page.waitForEvent("download"), page.click("#result a[download]")]);
  const table = readFileSync(await got.path(), "utf8").replace(/^\ufeff/, "").trimEnd().split(/\r?\n/);
  want(got.suggestedFilename() === "certificates.csv" && table.length === 11 && table[0].split(`","`).length === 19, `the saved table: ${table.length} lines, ${table[0]}`);
  want(new RegExp(JSON.parse(cert_of("authorship-map-valid")).credentialSubject.document.exported_sha256).test(table[4]), "the saved table does not carry the whole hash");
  await page.click("#clear");
  want(await page.locator("#result").isHidden() && await page.locator("#given").isHidden(), "Clear left something behind");
}, { query: "many.html" });
await run("files made to break the table: each spoils its own row at most", async ({ page, want }) => {
  await readyMany(page);
  const broken = cert_of("valid-not-anchored").toString("utf8").replace(/"human_typed":\s*"57\.1"/g, '"human_typed":NaN');
  want(broken.includes("NaN"), "nothing was broken");
  const r = await checkMany(page, [file("a honest.json", cert_of("valid-not-anchored")), file("b nan.json", Buffer.from(broken)), file("c \u202egpj.json", cert_of("valid-no-root-yet")),
    file("certificate.json", real_json), file("certificate.json", real_json), file("certificate.sig", real_sig.buffer)]);
  want(r.rows.length === 5 && r.rows[0].outcome === "valid" && r.rows[1].outcome !== "valid" && r.rows[2].outcome === "valid", JSON.stringify(r.rows));
  want(!/\u202e/.test(r.text) && r.rows[2].name === "c \ufffdgpj.json", "a file name turns the text round");
  want(r.rows.slice(3).every((x) => x.outcome === "unread" && /Several files here have this name/.test(x.why.join())), `one name twice: ${JSON.stringify(r.rows.slice(3))}`);
}, { query: "many.html" });
await run("a copy that names a version nobody reads: credited to no key, and no mark on the honest one", async ({ page, want }) => {
  await readyMany(page);
  const as = (v, more = (t) => t) => Buffer.from(more(cert_of("valid-not-anchored").toString("utf8").replace(/ledger-certificate\/v[\d.]+/g, `ledger-certificate/${v}`)));
  const r = await checkMany(page, [file("a honest.json", cert_of("valid-not-anchored")), file("b copy.json", as("v9", (t) => t.replace(/"57\.1"/g, '"99.9"')))]);
  want(r.rows[0].outcome === "valid" && !r.rows[0].flags.length && r.rows[0].key === 1, `the honest one: ${JSON.stringify(r.rows[0])}`);
  want(r.rows[1].outcome === "indeterminate" && r.rows[1].key === undefined && !r.rows[1].flags.length && !/99\.9/.test(r.text), `the copy: ${JSON.stringify(r.rows[1])}`);
  want(/signed only this one/.test(r.cells[0][5]), `the honest key: ${r.cells[0][5]}`);
  await page.goto(`${origin}/`);
  await ready(page);
  await page.setInputFiles("#certificate", file("copy.json", as("v9")));
  const one = await check(page);
  want(one.v.outcome === "indeterminate" && await page.locator("#ask-key").count() === 0, "alone, and the page asks about a key whose signature nobody checked");
}, { query: "many.html" });
await run("a stranger's certificate for a rival's text, and a company that replaced its key", async ({ page, want, context }) => {
  const LEDGER = "fundingmachine-ledger.vercel.app", first = JSON.parse(cert_of("valid-not-anchored")).issuer.id, second = JSON.parse(cert_of("cert-v0.3-not-anchored-yet")).issuer.id;
  let ours = [first];
  await context.route(`https://${LEDGER}/**`, (route) => {
    const did = new URL(route.request().url()).searchParams.get("did"), k = ours.includes(did);
    return route.fulfill({ status: k ? 200 : 404, contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: JSON.stringify(k
      ? { contract: "ledger-keys/v0", key: { did, ...(did === second || ours.length === 1 ? { status: "active", until: null } : { status: "retired", until: "2026-10-16T09:08:00.000Z" }) } } : { error: { code: "key_unknown" } }) });
  });
  await readyMany(page);
  const r = await checkMany(page, [file("a honest.json", cert_of("valid-not-anchored")), file("b other key.json", cert_of("cert-v0.3-not-anchored-yet"))]);
  const both = r.rows[1].outcome === "valid"; // an older verifier does not read a replaced key and cannot settle the second
  if (!both) { want(!r.rows[0].flags.length && r.rows[1].key === undefined, `a version not read is credited to a key: ${JSON.stringify(r.rows)}`); return; }
  want(/very same text as "b other key\.json"\. Nobody has confirmed yet who signed the other/.test(r.rows[0].flags.join(" ")), `before the answers: ${JSON.stringify(r.rows[0])}`);
  want(/replaced by Key 2, says a certificate/.test(r.cells[0][5]), `the first key: ${r.cells[0][5]}`);
  const ask = async () => { await page.click("#ask-keys"); await page.waitForFunction(() => !document.getElementById("ask-keys").disabled, null, { timeout: 30000 });
    return page.evaluate(() => ({ sum: document.getElementById("sum").textContent, only: document.querySelector("#only").parentElement.textContent, rows: [...document.querySelectorAll(".found tbody tr")].map((tr) => tr.textContent) })); };
  let now = await ask();
  want(now.sum === "1 valid, 1 not issued by the Ledger.", `the sum after a No: ${now.sum}`);
  want(!/very same text|same writing record/.test(now.rows.join()) && /Not the Ledger's/.test(now.rows[1]) && !/% typed/.test(now.rows[1]), `the rows after a No: ${now.rows.join(" | ")}`);
  // The same two, and the Ledger made every key: one company, which replaced its key.
  const keys = JSON.parse(cert_of("cert-v0.3-not-anchored-yet")).credentialSubject.key_handover.events.length;
  want(keys === 2, "the case changed");
  ours = { length: 9, includes: () => true };
  now = await ask();
  want(/replaced by Key 2: one signer/.test(now.rows[0]) && /replaced Key 1: one signer/.test(now.rows[1]) && !/Nobody has confirmed/.test(now.rows.slice(1).join()), `one company's two keys: ${now.rows.join(" | ")}`);
}, { query: "many.html" });
await run("the keys of a whole call: each asked about once, on the button, and a key that is not the Ledger's marked", async ({ page, want, context, asked }) => {
  const LEDGER = "fundingmachine-ledger.vercel.app", seen = [], ours = JSON.parse(cert_of("valid-not-anchored")).issuer.id;
  let down = false;
  await context.route(`https://${LEDGER}/**`, (route) => {
    const did = new URL(route.request().url()).searchParams.get("did");
    seen.push(did);
    if (down) return route.abort();
    return route.fulfill({ status: did === ours ? 200 : 404, contentType: "application/json", headers: { "access-control-allow-origin": "*" },
      body: JSON.stringify(did === ours ? { contract: "ledger-keys/v0", key: { did, status: "active", until: null } } : { error: { code: "key_unknown" } }) });
  });
  await readyMany(page);
  const r = await checkMany(page, [file("a.json", cert_of("valid-not-anchored")), file("b.json", cert_of("authorship-map-valid")), file("c.json", cert_of("tampered-after-signing")),
    file("d.pdf", readFileSync(join(site, "example-certificate.pdf")))]);
  want(!asked.has(LEDGER), "the Ledger was asked before the reader pressed the button");
  want(r.wide <= 390, `the page is ${r.wide} pixels wide`);
  const ask = async () => { await page.click("#ask-keys"); await page.waitForFunction(() => !document.getElementById("ask-keys").disabled, null, { timeout: 30000 }); return page.textContent("#asked"); };
  down = true;
  let said = await ask();
  want(/could not be had for 3 certificates\. That says nothing about their keys/.test(said), `no answer: ${said}`);
  down = false; seen.length = 0;
  said = await ask();
  const keys = [...new Set(r.rows.map((x) => x.key).filter(Boolean))].length;
  want(seen.length === keys && new Set(seen).size === keys, `${seen.length} questions for ${keys} keys`);
  const row = await page.textContent(".found tbody tr:last-child"), first = await page.textContent(".found tbody tr:first-child"), bad = await page.textContent(".found tbody tr:nth-child(3)");
  want(/Yes\./.test(first) && /No\.The Ledger did not make this key/.test(row) && !/Yes\.|No\./.test(bad), `${first} | ${row} | ${bad}`);
  want(/1 certificate needs a look because of a key/.test(said), said);
}, { viewport: { width: 390, height: 844 }, query: "many.html" });
await run("the companies of a whole call: each asked on the button, from the reader's own list, and what differs marked", async ({ page, want, context, asked }) => {
  const did_of = (name) => JSON.parse(cert_of(name)).issuer.id, ours = did_of("valid-not-anchored"), cors = { "access-control-allow-origin": "*" }, names = [];
  const other = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH", evil = '<img src=x onerror="document.title=1">.json';
  let status = "active", down = false;
  let zone = {};
  for (const host of ["dns.google", "cloudflare-dns.com"]) await context.route(`https://${host}/**`, (route) => {
    const name = new URL(route.request().url()).searchParams.get("name"), got = zone[name.replace("_provenance-ledger.", "")];
    names.push(`${host} ${name}`);
    return down ? route.abort() : route.fulfill({ status: 200, contentType: "application/dns-json", headers: cors, body: JSON.stringify(got ? { Status: 0, Answer: [{ type: 16, data: `"ledger-key=${got}"` }] } : { Status: 3 }) });
  });
  await context.route("https://fundingmachine-ledger.vercel.app/**", (route) => { const did = new URL(route.request().url()).searchParams.get("did");
    return route.fulfill({ status: 200, contentType: "application/json", headers: cors, body: JSON.stringify({ contract: "ledger-keys/v0", key: { did, status, until: null, ...(status === "compromised" ? { compromised_at: "2026-11-01T00:00:00.000Z" } : {}) } }) }); });
  await readyMany(page);
  const r = await checkMany(page, [file("acme.json", cert_of("valid-not-anchored")), file("bolt.json", cert_of("authorship-map-valid")), file("cork.json", cert_of("valid-no-root-yet")), file("dust.json", cert_of("tampered-after-signing")), file(evil, cert_of("valid-not-anchored"))]);
  const sorted = r.rows.map((x) => x.name), at = (name) => sorted.indexOf(name) + 1;
  want(![...asked].some((h) => /dns|ledger/.test(h)), "a company was asked about before the reader pressed the button");
  want((await page.inputValue("#companies")) === r.rows.filter((x) => x.key).map((x) => `${x.name}\t`).join("\n"), `the list begins as ${await page.inputValue("#companies")}`);
  const ask = async (text) => {
    names.length = 0;
    await page.fill("#companies", text);
    await page.click("#ask-companies");
    await page.waitForFunction(() => !document.getElementById("ask-companies").disabled, null, { timeout: 60000 });
    return { said: await page.textContent("#companies-answer"), rows: await page.evaluate(() => [...document.querySelectorAll(".found tbody tr")].map((tr) => tr.textContent)) };
  };
  let now = await ask("");
  want(/No company was asked/.test(now.said) && !names.length, `nothing written: ${now.said}`);
  zone = { "acme.example": ours, "bolt.example": other };
  now = await ask("acme.json\tacme.example\nbolt.json\tbolt.example\ncork.json\tcork.example\ndust.json\tacme.example\nnobody.json\tx.example");
  const row = (name) => now.rows[at(name) - 1];
  want(/Does acme\.example list it\?Yes\./.test(row("acme.json")), `listed: ${row("acme.json")}`);
  want(/Not this key\..*among them/.test(row("bolt.json")), `another key: ${row("bolt.json")}`);
  want(/Not listed\.(?!.*Ask the company)/.test(row("cork.json")), `no key: ${row("cork.json")}`);
  want(!/Does /.test(row("dust.json")) && /1 certificate was not asked about, because it has no signature that holds/.test(now.said), `a tampered one: ${row("dust.json")} ${now.said}`);
  want(/^1 listed by the company you gave, 1 from a company that lists no key, which says nothing for or against it, 1 needs a look\. 1 certificate has no company yet\./.test(now.said) && /Line 5 names no certificate/.test(now.said), `the sum: ${now.said}`);
  want(names.length === 6 && new Set(names).size === 6, `${names.length} questions: ${names.join(", ")}`);
  const one_key = did_of("valid-no-root-yet") === ours;
  want(/you gave them different companies/.test(row("cork.json")) === one_key, `one key and two companies: ${row("cork.json")}`);
  // The Ledger's word counts too, asked again: a key that leaked is no yes, though its company still lists it.
  status = "compromised";
  await page.click("#ask-keys");
  await page.waitForFunction(() => !document.getElementById("ask-keys").disabled, null, { timeout: 30000 });
  const leaked = await page.textContent(`.found tbody tr:nth-child(${at("acme.json")})`);
  want(/Take care\..*the key leaked/.test(leaked) && !/Yes\./.test(leaked), `a leaked key: ${leaked}`);
  status = "active"; down = true;
  now = await ask(`${evil}\tacme.example`);
  want(/Not checked\..*nothing about the certificate/.test(row(evil)) && await page.title() !== "1", `out of reach: ${row(evil)}`);
}, { query: "many.html" });
await run("a file that is no certificate: invalid or could not check, never valid", async ({ page, want }) => {
  await ready(page);
  await page.setInputFiles("#certificate", file("letter.pdf", Buffer.from("%PDF-1.4 a letter")));
  const r = await check(page);
  want(r.v.outcome !== "valid", "a letter is valid");
});

// The hand-over: a page of the named origin, and one of another, each opens this page and posts the same files.
for (const [host, accepted] of [["api.fundingmachine.ai", true], ["api.fundingmachine.ai.example.com", false]]) {
  await run(`handed over by ${host}: ${accepted ? "taken, and checked once the reader asks" : "refused"}`, async ({ context, want }) => {
    const opener = await context.newPage();
    const bytes = [...readFileSync(join(real, "certificate.pdf"))];
    await context.route(`https://${host}/**`, (route) => route.fulfill({ status: 200, contentType: "text/html", body: "<!doctype html><title>opener</title>" }));
    await opener.goto(`https://${host}/`);
    const [popup] = await Promise.all([context.waitForEvent("page"), opener.evaluate(([url, data]) => {
      window.SAID = [];
      const post = (w) => w.postMessage({ fm: "fm-verify/handoff", version: 1, files: [{ role: "certificate", name: "ours.pdf", bytes: new Uint8Array(data).buffer }] }, new URL(url).origin);
      window.addEventListener("message", (e) => { window.SAID.push(e.data); if (e.data.fm === "fm-verify/ready") post(e.source); });
      const w = window.open(`${url}/#check`);
      window.again = () => post(w);
    }, [origin, bytes])]);
    await answerExplorers(popup, heights, new Set());
    await ready(popup);
    if (!accepted) await opener.evaluate(() => window.again());
    await popup.waitForTimeout(500);
    const taken = await popup.evaluate(() => document.getElementById("given-certificate").textContent);
    want(taken.startsWith("ours.pdf") === accepted, `the certificate field says "${taken}"`);
    want(await popup.evaluate(() => window.VERDICT === undefined), "checked before the reader pressed Check");
    want((await opener.evaluate(() => window.SAID.length)) === (accepted ? 1 : 0), "the opener heard more or less than 'ready'");
    if (accepted) want((await check(popup)).v.outcome === "valid", "the handed certificate is not valid");
  });
}
for (const viewport of [{ width: 1280, height: 900 }, { width: 390, height: 844 }]) {
  await run(`the timeline at ${viewport.width} pixels: every anchor, still, played and listed; no sideways scrolling`, async ({ page, want }) => {
    await ready(page);
    const n = timeline.anchors.length;
    const lights = () => page.evaluate(() => [...document.querySelectorAll("#plot [data-light]")].filter((c) => c.getAttribute("visibility") !== "hidden").length);
    want(await lights() === n, `${await lights()} lights drawn, ${n} anchors`);
    const of = (kind) => timeline.anchors.filter((a) => a.kind === kind).length;
    want((await page.textContent("#fig-sum")).includes(`: ${of("records")} anchors of records and ${of("hour")} certificate hours`), await page.textContent("#fig-sum"));
    const threads = await page.locator("#plot .thread").count(), confirmed = timeline.anchors.filter((a) => a.height !== null).length;
    want(threads === confirmed, `${threads} threads to a block, ${confirmed} anchors in Bitcoin`);
    await page.fill("#day", "0");
    const day0 = timeline.anchors.filter((a) => a.at.slice(0, 10) === timeline.anchors[0].at.slice(0, 10)).length;
    want(await lights() === day0, `${await lights()} lights on the first day, ${day0} anchors`);
    await page.fill("#day", await page.getAttribute("#day", "max"));
    await page.click("#play");
    await page.waitForFunction(() => document.getElementById("play").getAttribute("aria-label") === "Play the days", null, { timeout: 60000 });
    want(await lights() === n, "played to the end, some anchors are missing");
    await page.focus("#plot svg");
    await page.keyboard.press("ArrowRight");
    want((await page.textContent("#fig-read")).startsWith("Anchor of "), "the arrow keys read no anchor");
    await page.click("#fig-table summary");
    await page.waitForSelector("#fig-table tbody tr");
    want(await page.locator("#fig-table tbody tr").count() === n, "the table does not list every anchor");
    await page.click("#example");
    await page.waitForSelector("#given-certificate:not([hidden])");
    want((await check(page)).v.outcome === "valid", "not valid");
    const wide = await page.evaluate(() => ({ w: document.documentElement.scrollWidth, by: [...document.querySelectorAll("body *")]
      .filter((e) => e.getBoundingClientRect().right > innerWidth + 1 && !e.closest(".scroll")).slice(0, 3).map((e) => `${e.tagName}.${e.className}`) }));
    want(wide.w <= viewport.width, `the page is ${wide.w} pixels wide: ${wide.by}`);
  }, { viewport });
}
const hour = timeline.anchors.find((a) => a.kind === "hour");
await run("a link to one light opens the page at it", async ({ page, want }) => {
  await ready(page);
  const at = await page.textContent("#fig-read");
  want(at.startsWith("The hour that closed at") && at.includes(`block ${hour.height},`), at);
  want(await page.evaluate(() => document.getElementById("timeline").getBoundingClientRect().top < innerHeight), "the timeline is not in view");
}, { query: `?at=${hour.at}#timeline` });
await run("an old link to the anchors page goes on to it", async ({ page, want }) => {
  await page.waitForURL(/anchors\.html/);
  want(page.url() === `${origin}/anchors.html?commit=${timeline.commit}`, page.url());
}, { query: `?commit=${timeline.commit}` });

// The conformance cases, each as the request the page would make, through the verifier the page loaded.
const b64 = (p) => readFileSync(p).toString("base64");
const pem = (p) => { const d = readFileSync(p); return d.includes("-----BEGIN") ? d.toString("ascii") : `-----BEGIN X509 CRL-----\n${d.toString("base64").replace(/.{64}/g, "$&\n")}\n-----END X509 CRL-----\n`; };
const events = (p) => { const d = JSON.parse(readFileSync(p, "utf8")); return Array.isArray(d) ? d : d.events; };
function request(kind, dir, exp) {
  const at = (p) => join(dir, p);
  const req = { kind, network: exp.network || "mainnet",
    headers: [...(exp.headers_chain || []).map((h) => ({ kind: "chain", data: b64(at(h.path)), start: h.start || 0 })),
      ...(exp.headers || []).map((h) => ({ kind: "sparse", text: readFileSync(at(h), "utf8") }))],
    roots: (exp.roots || []).map((p) => readFileSync(at(p), "ascii")), chain: (exp.chain || []).map((p) => readFileSync(at(p), "ascii")),
    crls: (exp.crls || []).map((p) => pem(at(p))) };
  if (kind === "ots") req.proof = b64(at("proof.ots"));
  if (kind === "rfc3161") req.token = b64(at("token.tsr"));
  if (kind !== "record-certificate" && exp.file) req.file = b64(at(exp.file));
  if (/certificate/.test(kind)) {
    const name = exp.certificate || "certificate.json";
    req.certificate_file = b64(at(name));
    if (kind === "record-certificate" && name.endsWith(".json") && existsSync(at("certificate.sig"))) req.signature = b64(at("certificate.sig"));
    if (exp.events) req.events = events(at(exp.events));
    if (exp.authorship) req.authorship_file = b64(at(exp.authorship));
    if (exp.index) req.index = JSON.parse(readFileSync(at(exp.index), "utf8"));
  }
  if (kind === "chain") {
    req.events = events(at("events.json"));
    if (exp.disclosure) req.disclosure = JSON.parse(readFileSync(at(exp.disclosure), "utf8"));
  }
  return req;
}
{
  const page = await browser.newPage();
  const problems = [];
  watch(page, problems);
  await page.goto(`${origin}/`);
  await ready(page);
  const reads = await readsMap(page); // a pinned release from before v0.5.0 reads no map
  // The suite is today's and the page's verifier may be an earlier release: a case it is known to get wrong says since when it is right.
  let n = 0;
  const known = [];
  for (const kind of ["certificate", "record-certificate", "ots", "rfc3161", "chain"]) for (const c of readdirSync(fixture(kind)).sort()) {
    const dir = fixture(kind, c);
    if (!existsSync(join(dir, "expected.json"))) continue;
    const exp = JSON.parse(readFileSync(join(dir, "expected.json"), "utf8"));
    if (exp.authorship && !reads) continue;
    const v = await page.evaluate((r) => window.verifyJson(r), request(kind, dir, exp));
    if (exp.since && v.tool && older(v.tool.version, exp.since)) { known.push(`${kind}/${c}, right since ${exp.since}`); continue; }
    const failing = (v.checks || []).filter((x) => x.status === "fail").map((x) => x.id);
    if (v.outcome !== exp.outcome) problems.push(`${kind}/${c}: ${v.outcome || v.error}, expected ${exp.outcome}`);
    else if (failing.join() !== (exp.failing || []).join()) problems.push(`${kind}/${c}: failing ${failing}, expected ${exp.failing || "none"}`);
    n += 1;
  }
  failed += problems.length;
  console.log(problems.length ? `FAIL the conformance cases\n  ${problems.join("\n  ")}` : `ok   ${n} conformance cases, through the page${known.length ? `; not held against this older release: ${known.join("; ")}` : ""}`);
}
await browser.close();
server.close();
process.exit(failed ? 1 : 0);
