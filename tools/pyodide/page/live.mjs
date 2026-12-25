// The served address in a real browser, with nothing stood in for: the real explorers, GitHub and the Ledger's record.
// It presses what a visitor presses. Fails on a verdict other than valid, a policy violation, or an anchor missing
// from the timeline. With playwright-core installed:
//
//   node live.mjs https://verify.fundingmachine.ai OUT_DIR CERTIFICATE_DIR AUTHORSHIP_PDF [chrome executable]
//
// CERTIFICATE_DIR holds a certificate anchored in Bitcoin with its document and its events (certificate.json,
// document.txt, events.json), as a company would hand them over. AUTHORSHIP_PDF is a certificate PDF that carries the
// full authorship map and the text it covers.
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromium } from "playwright-core";

const [address, out, given, authorship, chrome] = process.argv.slice(2);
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
  await page.locator("#timeline figure").screenshot({ path: join(out, "timeline.png") });
  await page.click("#example");
  await page.waitForSelector("#given-certificate:not([hidden])");
  const v = await verdict(page, 120000);
  want(v.outcome === "valid", `outcome ${v.outcome || v.error}`);
  await page.locator("#result").screenshot({ path: join(out, "certificate.png") });
  return `${v.outcome}, ${count} lights in the timeline`;
});
await run("a certificate with its document and events, dropped in as a company would", "/#certificate", async (page, want) => {
  for (const [id, name] of [["certificate", "certificate.json"], ["document", "document.txt"], ["events", "events.json"]]) {
    await page.setInputFiles(`#${id}`, join(given, name));
  }
  const v = await verdict(page, 120000);
  want(v.outcome === "valid", `outcome ${v.outcome || v.error}`);
  const short = (v.checks || []).filter((c) => c.status !== "pass").map((c) => `${c.id}: ${c.status}`);
  want(!short.length, `not every check passed: ${short.join(", ")}`);
  await page.click("#ask-key");
  await page.waitForFunction(() => /^(Yes|No|Take care|Not checked)\./.test(document.getElementById("key-answer").textContent), null, { timeout: 30000 });
  const key = await page.textContent("#key-answer");
  want(/^Yes\. The Ledger made this key/.test(key), `the Ledger's own certificate's key: ${key}`);
  await page.locator("#result").screenshot({ path: join(out, "handed-over.png") });
  const bitcoin = (v.checks || []).find((c) => c.id === "certificate.opentimestamps");
  want(bitcoin, "no Bitcoin check in the verdict");
  return `${v.outcome}, ${(v.checks || []).length} checks passed; ${bitcoin ? bitcoin.detail || bitcoin.summary || "" : ""}`;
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
