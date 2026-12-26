// The served address in a real browser, with nothing stood in for: the real explorers, GitHub and the Ledger's record.
// It presses what a visitor presses. Fails on a verdict other than valid, a policy violation, or an anchor missing
// from the timeline. With playwright-core installed:
//
//   node live.mjs https://verify.fundingmachine.ai OUT_DIR CERTIFICATE_DIR AUTHORSHIP_PDF HANDOVER_DIR CHANGED_DIR COMPANY_MODULE PASSKEY_DIR WITHHELD_DIR [chrome executable]
//
// CERTIFICATE_DIR holds a certificate anchored in Bitcoin with its document and its events (certificate.json,
// document.txt, events.json), as a company would hand them over. AUTHORSHIP_PDF is a certificate PDF that carries the
// full authorship map and the text it covers. HANDOVER_DIR holds a certificate the live Ledger issued after
// it had replaced the key that signed the hour (certificate.json); the Ledger must know both keys. CHANGED_DIR
// holds a test certificate and its events, changed after an earlier signature (tools/make_page_fixture.py). COMPANY_MODULE is page/company.mjs.
// PASSKEY_DIR holds a certificate the live Ledger issued, with its events, signed with a test passkey. WITHHELD_DIR holds
// another, given with events in which the Ledger withholds a person's id.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { chromium } from "playwright-core";
import { TWO_TEXTS, docx } from "./docx.mjs";

const [address, out, given, authorship, handover, changed, company, passkey, withheld, chrome] = process.argv.slice(2);
const browser = await chromium.launch(chrome ? { executablePath: chrome } : { channel: "chrome" });
let failed = 0;
async function run(name, path, act) {
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 }, deviceScaleFactor: 2 });
  const problems = [];
  const hosts = new Set();
  page.on("console", (m) => { if (/Content Security Policy|Refused to/i.test(m.text())) problems.push(`policy: ${m.text().slice(0, 200)}`); });
  page.on("pageerror", (e) => problems.push(`page error: ${String(e).slice(0, 200)}`));
  page.on("request", (r) => { if (r.url().startsWith("https:")) hosts.add(new URL(r.url()).host); });
  let said = "";
  try {
    await page.goto(`${address}${path}`);
    await page.waitForFunction(() => /^(Check|Verify)$/.test(document.getElementById("go").textContent), null, { timeout: 180000 });
    said = await act(page, (ok, text) => { if (!ok) problems.push(text); });
  } catch (e) { problems.push(String(e).slice(0, 400)); }
  await page.close();
  failed += problems.length;
  console.log(problems.length ? `FAIL ${name}\n  ${problems.join("\n  ")}` : `ok   ${name}: ${said}; asked ${[...hosts].sort().join(", ")}`);
}
async function verdict(page, timeout) {
  await page.click("#go");
  await page.waitForFunction(() => window.VERDICT, null, { timeout });
  return page.evaluate(() => window.VERDICT);
}

await run("the public certificate, against the real explorers", "/", async (page, want) => {
  const count = await page.evaluate(async () => (await (await fetch("anchors.json")).json()).anchors.length);
  await page.waitForSelector("#plot svg");
  want(await page.locator("#plot [data-light]").count() === count, "the timeline does not draw every anchor in anchors.json");
  const own = await page.evaluate(async () => {
    const faces = await document.fonts.load('16px "Mona Sans"');
    const icon = await new Promise((done) => {
      const image = new Image();
      image.onload = () => done(true);
      image.onerror = () => done(false);
      image.src = document.querySelector("link[rel=icon]").href;
    });
    return { faces: faces.length, loaded: faces.every((f) => f.status === "loaded"), used: getComputedStyle(document.body).fontFamily, icon };
  });
  want(own.faces > 0 && own.loaded && /^"?Mona Sans/.test(own.used) && own.icon, `the page's own typeface or icon did not load: ${JSON.stringify(own)}`);
  await page.locator("#timeline").screenshot({ path: join(out, "timeline.png") });
  await page.click("#example");
  await page.waitForSelector("#given-certificate:not([hidden])");
  const v = await verdict(page, 120000);
  want(v.outcome === "valid", `outcome ${v.outcome || v.error}`);
  await page.locator("#result").screenshot({ path: join(out, "certificate.png") });
  return `${v.outcome}, ${count} anchors in the ring, the page's own typeface and icon loaded`;
});
await run("a certificate with its document and events, dropped in as a company would", "/#certificate", async (page, want) => {
  for (const [id, name] of [["certificate", "certificate.json"], ["document", "document.txt"], ["events", "events.json"]]) {
    await page.setInputFiles(`#${id}`, join(given, name));
  }
  const v = await verdict(page, 120000);
  want(v.outcome === "valid", `outcome ${v.outcome || v.error}`);
  const short = (v.checks || []).filter((c) => c.status !== "pass").map((c) => `${c.id}: ${c.status}`);
  want(!short.length, `not every check passed: ${short.join(", ")}`);
  // The application as a funder might get it: the certified text, and the same with one word changed.
  const text = readFileSync(join(given, "document.txt"), "utf8"), word = text.match(/\p{L}{5,}/u)[0];
  const compared = async (body) => {
    await page.evaluate(() => { window.COMPARED = undefined; });
    await page.fill("#received-text", body);
    await page.click("#compare");
    await page.waitForFunction(() => window.COMPARED, null, { timeout: 60000 });
    return page.evaluate(() => window.COMPARED);
  };
  const same = await compared(text), changed = await compared(text.replace(word, "9999"));
  want(same.outcome === "same" && changed.outcome === "differs" && changed.kinds.join() === "changed", `the comparison: ${JSON.stringify([same, changed])}`);
  // And as a Word file: the same words, and then with a paragraph only some versions of Word show.
  const word_file = async (name, buffer) => {
    await page.evaluate(() => { window.COMPARED = undefined; });
    await page.setInputFiles("#received", { name, mimeType: "application/octet-stream", buffer });
    await page.waitForFunction(() => window.COMPARED, null, { timeout: 60000 });
    return page.evaluate(() => document.getElementById("comparison").innerText);
  };
  const as_word = await word_file("as sent.docx", docx(text.split("\n"))), doubtful = await word_file("two texts.docx", docx(text.split("\n"), TWO_TEXTS));
  want(/The same words\./.test(as_word), `the text in a Word file: ${as_word.slice(0, 300)}`);
  want(/This page cannot tell\./.test(doubtful) && !/The same words\./.test(doubtful), `a Word file that can show other words: ${doubtful.slice(0, 300)}`);
  await page.click("#ask-key");
  await page.waitForFunction(() => /^(Yes|No|Take care|Not checked)\./.test(document.getElementById("key-answer").textContent), null, { timeout: 30000 });
  const key = await page.textContent("#key-answer");
  want(/^Yes\. The Ledger made this key/.test(key), `the Ledger's own certificate's key: ${key}`);
  await page.locator("#result").screenshot({ path: join(out, "handed-over.png") });
  const bitcoin = (v.checks || []).find((c) => c.id === "certificate.opentimestamps");
  want(bitcoin, "no Bitcoin check in the verdict");
  return `${v.outcome}, ${(v.checks || []).length} checks passed; one changed word found in the application; a Word file with two texts answered "This page cannot tell"; ${bitcoin ? bitcoin.detail || bitcoin.summary || "" : ""}`;
});
await run("one PDF that carries its text and its authorship map: every part marked by origin", "/#certificate", async (page, want) => {
  await page.setInputFiles("#certificate", authorship);
  const v = await verdict(page, 120000);
  want(v.outcome === "valid", `outcome ${v.outcome || v.error}`);
  const laid = (v.checks || []).find((c) => c.id === "certificate.authorship_text");
  want(laid && laid.status === "pass", "the parts were not laid over the text");
  const marks = await page.locator("#result .words mark").count();
  want(laid && laid.data && marks === laid.data.parts.length && marks > 1, `${marks} parts marked`);
  await page.locator("#result").screenshot({ path: join(out, "authorship.png") });
  await page.click("#ask-key");
  await page.waitForFunction(() => /^(Yes|No|Take care|Not checked)\./.test(document.getElementById("key-answer").textContent), null, { timeout: 30000 });
  const key = await page.textContent("#key-answer");
  want(/^No\. The Ledger did not make this key/.test(key), `a test key: ${key}`);
  return `${v.outcome}, ${marks} parts marked`;
});
await run("a certificate whose issuer replaced its key since the hour was sealed", "/#certificate", async (page, want) => {
  await page.setInputFiles("#certificate", join(handover, "certificate.json"));
  const v = await verdict(page, 120000);
  want(v.outcome === "valid", `outcome ${v.outcome || v.error}`);
  const passed = (v.checks || []).find((c) => c.id === "certificate.key_handover");
  want(passed && passed.status === "info" && passed.data.keys.length === 1, "the earlier key is not named");
  const failing = (v.checks || []).filter((c) => c.status === "fail").map((c) => c.id);
  want(!failing.length, `failing: ${failing.join(", ")}`);
  await page.click("#ask-key");
  await page.waitForFunction(() => /^(Yes|No|Take care|Not checked)\./.test(document.getElementById("key-answer").textContent), null, { timeout: 30000 });
  const key = await page.textContent("#key-answer");
  want(/^Yes\./.test(key) && /earlier key/.test(key), `the Ledger's answer about both keys: ${key}`);
  await page.locator("#result").screenshot({ path: join(out, "handover.png") });
  return `${v.outcome}, ${passed ? passed.data.keys.length : 0} earlier key named; ${key}`;
});
await run("changed after an earlier signature: each change with its reason", "/#certificate", async (page, want) => {
  await page.setInputFiles("#certificate", join(changed, "certificate.json"));
  await page.setInputFiles("#events", join(changed, "events.json"));
  const v = await verdict(page, 120000);
  want(v.outcome === "valid", `outcome ${v.outcome || v.error}`);
  const rows = await page.locator(".reasons tbody tr").allInnerTexts();
  want(rows.length === 6 && /Asked, and none was given/.test(rows[3]) && /nobody was asked/.test(rows[2]) && /funder asked/.test(rows[5]), `the changes: ${rows.join(" | ")}`);
  await page.locator("#result").screenshot({ path: join(out, "changed.png") });
  return `${v.outcome}, ${rows.length} changes listed`;
});
{ // Both DNS services give any web page the records of a name that has some, in the shape page/company.mjs reads.
  const { RESOLVERS } = await import(pathToFileURL(company).href), page = await browser.newPage();
  await page.goto("https://example.com/");
  const said = await page.evaluate((all) => Promise.all(all.map((u) => fetch(u, { headers: { Accept: "application/dns-json" } }).then((r) => r.json(), String))), RESOLVERS.map(([, address]) => address("example.com")));
  const good = said.every((a) => a.Status === 0 && a.Answer.some((x) => x.type === 16 && /v=spf1/.test(x.data)));
  failed += good ? 0 : 1;
  console.log(`${good ? "ok  " : "FAIL"} both DNS services answer a web page: ${JSON.stringify(said).slice(0, 700)}`);
  await page.close();
}
await run("signed with a passkey: the passkey's own signature checked", "/#certificate", async (page, want) => {
  await page.setInputFiles("#certificate", join(passkey, "certificate.json"));
  await page.setInputFiles("#events", join(passkey, "events.json"));
  const v = await verdict(page, 120000);
  const said = await page.locator("#signing").count() ? await page.$eval("#signing", (h) => h.nextElementSibling.textContent) : "the page does not say how it was signed";
  want(v.outcome === "valid" && (v.checks || []).some((c) => c.id === "certificate.anchor_inclusion" && c.status === "pass") && /^A passkey signed it\./.test(said), `outcome ${v.outcome || v.error}: ${said}`);
  await page.click("#ask-key");
  await page.waitForFunction(() => /^(Yes|No)/.test(document.getElementById("key-answer").textContent), null, { timeout: 60000 });
  const key = await page.textContent("#key-answer");
  want(/^Yes\./.test(key), `the Ledger's own key: ${key}`);
  await page.locator("#result").screenshot({ path: join(out, "passkey.png") });
  return `${v.outcome}; ${said}; ${key}`;
});
await run("a person's id withheld by the Ledger: not fully checked, and never called altered", "/#certificate", async (page, want) => {
  await page.setInputFiles("#certificate", join(withheld, "certificate.json"));
  await page.setInputFiles("#events", join(withheld, "events.json"));
  const v = await verdict(page, 120000), chain = (v.checks || []).find((c) => c.id === "certificate.chain");
  const why = chain ? [chain.summary, ...(chain.reasons || [])].join("; ") : "no check of the events", shown = await page.textContent("#result");
  want(v.outcome === "indeterminate" && chain && chain.status === "not_checked" && /withholds a person's id in 1 event \(first at seq 5\)/.test(shown), `outcome ${v.outcome || v.error}: ${why}`);
  want(!(v.checks || []).some((c) => c.status === "fail") && await page.locator("#signing").count() === 0, "a failure, or a word on how it was signed");
  await page.locator("#result").screenshot({ path: join(out, "withheld.png") });
  return `${v.outcome}; ${why}`;
});
if ((await fetch(`${address}/company.mjs`)).ok) await run("the company the reader knows: both DNS services answer, and an address with no record is no finding", "/#certificate", async (page, want) => {
  await page.setInputFiles("#certificate", join(handover, "certificate.json"));
  await verdict(page, 120000);
  await page.fill("#company", "example.com"); // reserved for examples (RFC 2606): it lists no key
  await page.click("#ask-company");
  await page.waitForFunction(() => /^(Yes|Not|Take care)/.test(document.getElementById("company-answer").textContent), null, { timeout: 60000 });
  const said = await page.textContent("#company-answer");
  want(/^Not listed\. example\.com lists no key/.test(said), said);
  await page.locator("#result .company").screenshot({ path: join(out, "company.png") });
  return said;
});
if ((await fetch(`${address}/many.html`)).ok) await run("three certificates in one drop, one of them altered, and the keys asked about", "/many.html", async (page, want) => {
  const cert = readFileSync(join(given, "certificate.json"));
  await page.setInputFiles("#files", [["a.json", cert], ["b.json", Buffer.from(cert.toString("utf8").replace(/("doc_id":\s*")./, "$1x"))], ["c.pdf", readFileSync(authorship)]]
    .map(([name, buffer]) => ({ name, mimeType: "application/octet-stream", buffer })));
  await page.click("#go");
  await page.waitForFunction(() => window.RESULTS, null, { timeout: 180000 });
  const rows = await page.evaluate(() => window.RESULTS);
  want(Array.isArray(rows) && rows.map((r) => r.outcome).join() === "valid,invalid,valid" && rows[0].time === "Bitcoin", JSON.stringify(rows));
  await page.click("#ask-keys");
  await page.waitForFunction(() => window.ASKED, null, { timeout: 60000 });
  const asked = await page.evaluate(() => window.ASKED), cells = await page.locator(".found tbody tr").allTextContents();
  want(asked.bad === 1 && asked.missed === 0 && /Yes\./.test(cells[0]) && /No\./.test(cells[2]), `${JSON.stringify(asked)}: ${cells.join(" | ")}`);
  let companies = "";
  if (await page.locator("#companies").count()) {
    await page.fill("#companies", "a.json\texample.com");
    await page.click("#ask-companies");
    await page.waitForFunction(() => window.COMPANIES, null, { timeout: 60000 });
    companies = `; ${await page.textContent("#companies-answer")}`;
    want(/1 from a company that lists no key/.test(companies) && /Does example\.com list it\?Not listed\./.test(await page.textContent(".found tbody tr:first-child")), companies);
  }
  await page.locator("#result").screenshot({ path: join(out, "many.png") });
  return `valid, not valid, valid; the test key marked${companies}`;
});
else console.log("not run: many certificates in one drop, because the address does not serve many.html yet");
await run("every anchor of the public mirror at the page's own commit, with the Ledger's record", "/anchors.html", async (page, want) => {
  const v = await verdict(page, 600000);
  const anchors = (v.checks || []).filter((c) => c.id.startsWith("anchor_set.") && c.data && c.data.verdict);
  want(v.outcome === "valid", `outcome ${v.outcome || v.error}`);
  const text = await page.textContent("#result");
  want(text.includes("held the same bytes for all"), "the Ledger's record was not compared, or differs");
  writeFileSync(join(out, "anchors-verdict.json"), `${JSON.stringify(v, null, 1)}\n`);
  return `${v.outcome}, ${anchors.length} anchors`;
});
await browser.close();
process.exit(failed ? 1 : 0);
