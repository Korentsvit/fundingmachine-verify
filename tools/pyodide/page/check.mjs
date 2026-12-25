// Runs the anchors page (page/anchors.html, built by tools/build_page.py) in a real browser, served with
// the Content Security Policy the build wrote, and answers its requests to GitHub, the Ledger's record and the two
// explorers from local copies: a checkout of the public mirror at COMMIT and a headers file. Fails on a policy
// violation, a wrong outcome, or a page that does not say what it relied on. With playwright-core installed:
//
//   node check.mjs SITE MIRROR_CHECKOUT COMMIT HEADERS_FILE [chrome executable]
//
// With FIRST_ONLY=1 in the environment, only the first case: for the whole mirror, too large to repeat five times.
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { chromium } from "playwright-core";
import { answerExplorers, cors, headersOf, serve } from "./site.mjs";

const [site, mirror, commit, headersFile, chrome] = process.argv.slice(2);
// A site built with a pin file (--release) must say which release it serves, and give the install line with its hash.
const built = JSON.parse(readFileSync(join(site, "site.json"), "utf8"));
const { server, origin } = await serve(site);

// The local copies.
const anchorsDir = join(mirror, "anchors");
const shaOf = (file) => createHash("sha256").update(readFileSync(file)).digest("hex");
const heights = headersOf(headersFile);

async function run(name, { query = `?commit=${commit}`, alter = {}, expect, viewport }) {
  const browser = await chromium.launch(chrome ? { executablePath: chrome } : { channel: "chrome" });
  const page = await browser.newPage(viewport ? { viewport } : {});
  const refused = [];
  const asked = new Set();
  let busy = 4; // GitHub answers the first proof file 503 this many times, as it did on 25 December 2026
  page.on("console", (m) => { if (/Content Security Policy|Refused to/i.test(m.text())) refused.push(m.text().slice(0, 200)); });
  page.on("pageerror", (e) => refused.push(`page error: ${String(e).slice(0, 200)}`));
  await page.route(/^https:\/\/raw\.githubusercontent\.com\//, (route) => {
    const u = new URL(route.request().url());
    asked.add("github");
    const m = u.pathname.match(/^\/Korentsvit\/fundingmachine-anchors\/([0-9a-f]{40})\/anchors\/(.+)$/);
    const file = m && m[1] === commit ? join(anchorsDir, ...m[2].split("/")) : null;
    if (!file || m[2].includes("..") || !existsSync(file)) return route.fulfill({ status: 404, headers: cors, body: "404: Not Found" });
    if (alter.index && m[2] === "index.jsonl") return route.fulfill({ status: 200, headers: cors, body: alter.index });
    if (m[2].endsWith("root.preimage") && busy && (asked.busy ??= m[2]) === m[2]) { busy -= 1; return route.fulfill({ status: 503, headers: cors, body: "" }); }
    return route.fulfill({ status: 200, headers: { ...cors, "Content-Type": "text/plain; charset=utf-8" }, body: readFileSync(file) });
  });
  await page.route(/^https:\/\/fundingmachine-ledger\.vercel\.app\/api\/anchors/, (route) => {
    const u = new URL(route.request().url());
    asked.add("record");
    const path = u.searchParams.get("path");
    if (alter.recordMissing && path === alter.recordMissing) return route.fulfill({ status: 404, headers: cors, body: "{}" });
    const file = join(anchorsDir, ...path.split("/"));
    if (path.includes("..") || !existsSync(file) || shaOf(file) !== u.searchParams.get("sha256")) return route.fulfill({ status: 404, headers: cors, body: "{}" });
    return route.fulfill({ status: 200, headers: cors, body: readFileSync(file) });
  });
  await answerExplorers(page, heights, asked, alter);
  await page.goto(`${origin}/anchors.html${query}`);
  await page.waitForFunction(() => !document.getElementById("go").disabled, null, { timeout: 180000 });
  await page.click("#go");
  await page.waitForFunction(() => window.VERDICT, null, { timeout: 300000 });
  const verdict = await page.evaluate(() => window.VERDICT);
  const shown = await page.evaluate(() => ({
    text: document.getElementById("result").innerText,
    headerRows: document.querySelectorAll("#result table")[0] ? document.querySelectorAll("#result table")[0].querySelectorAll("tbody tr").length : 0,
    wide: document.documentElement.scrollWidth,
    widest: [...document.querySelectorAll("body *")].filter((e) => e.getBoundingClientRect().right > window.innerWidth + 1)
      .filter((e) => !e.closest(".scroll")).slice(0, 3).map((e) => `${e.tagName.toLowerCase()}.${e.className}: ${e.textContent.slice(0, 40)}`),
    frame: !!document.querySelector("#result iframe[sandbox='']"),
    build: document.getElementById("build-text").textContent,
  }));
  await browser.close();
  const problems = [...refused.map((r) => `policy: ${r}`), ...expect(verdict, shown, asked)];
  console.log(problems.length ? `FAIL ${name}\n  ${problems.join("\n  ")}` : `ok   ${name}`);
  return problems.length;
}

const anchors = (v) => (v.checks || []).filter((c) => c.id.startsWith("anchor_set.") && c.data && c.data.verdict);
const confirmed = (v) => anchors(v).filter((c) => (c.data.verdict.checks || []).some((x) => x.id === "ledger_anchor.ots" && x.status === "pass"));
let failed = 0;
failed += await run("the mirror at the commit, both explorers, the record compared", {
  expect: (v, s, asked) => [
    ...(v.outcome === "valid" ? [] : [`outcome ${v.outcome || v.error}, expected valid`]),
    ...(asked.busy ? [] : ["no file was refused at first"]),
    ...(s.text.includes("VALID") && s.text.includes("Relied on") && s.text.includes("Does not establish") ? [] : ["the outcome, Relied on or Does not establish is not shown"]),
    ...(s.text.includes("held the same bytes for all") ? [] : ["the record comparison is not stated"]),
    ...(s.headerRows === heights.size ? [] : [`${s.headerRows} header rows shown, ${heights.size} expected`]),
    ...(s.frame ? [] : ["no sandboxed report frame"]),
    ...(["github", "record", "mempool.space", "blockstream.info"].every((h) => asked.has(h)) ? [] : [`asked only ${[...asked]}`]),
    ...(!built.fmverify.release ? [] : [
      ...(s.build.includes(`the release tagged ${built.fmverify.tag} (${built.fmverify.release}), commit ${built.fmverify.commit}`)
        ? [] : [`the build does not name the release ${built.fmverify.tag}`]),
      ...(s.build.includes(`this page hashed what it loaded: the same`) ? [] : ["the page did not find the pinned wheel's hash in what it loaded"]),
      ...(s.text.includes(`pip install "${built.wheel.url}#sha256=${built.wheel.sha256}"`) ? [] : ["no install line with the release's address and hash"]),
    ]),
    ...(console.log(`     ${anchors(v).length} anchors, ${confirmed(v).length} confirmed in Bitcoin, ${s.headerRows} headers`) || []),
  ],
});
if (process.env.FIRST_ONLY) { server.close(); process.exit(failed ? 1 : 0); }
failed += await run("one explorer gives another block's header: the verifier finds the disagreement", {
  alter: { headerHost: "blockstream.info", headerHeight: [...heights.keys()][0] },
  expect: (v) => (v.outcome === "invalid" ? [] : [`outcome ${v.outcome || v.error}, expected invalid`]),
});
failed += await run("the record lacks one file: the page says the sources differ", {
  alter: { recordMissing: "index.jsonl" },
  expect: (v, s) => [...(s.text.includes("The two sources differ") && s.text.includes("index.jsonl") ? [] : ["the difference is not shown"])],
});
failed += await run("a commit the mirror does not have: could not check, no verdict", {
  query: `?commit=${"0".repeat(40)}`,
  expect: (v, s) => [...(v.error && s.text.includes("Could not check") ? [] : ["no 'Could not check'"])],
});
failed += await run("an explorer out of reach: no verdict, and plain that nothing failed", {
  alter: { down: ["blockstream.info"] },
  expect: (v, s) => [...(v.error && s.text.includes("blockstream.info did not give the Bitcoin blocks asked for") && s.text.includes("nothing was found wrong and nothing was confirmed") ? [] : [`it says ${s.text.slice(0, 300)}`])],
});
failed += await run("the record names a path that is no anchor: found wrong, so the page does not say that nothing was", {
  alter: { index: '{"path":"../elsewhere"}\n' },
  expect: (v, s) => [...(v.error && s.text.includes("names paths that are not anchors") && s.text.includes("This is no verdict.") && !s.text.includes("nothing was found wrong") ? [] : [`it says ${s.text.slice(0, 300)}`])],
});
failed += await run("on a 390-pixel screen, no sideways scrolling", {
  viewport: { width: 390, height: 844 },
  expect: (v, s) => [...(s.wide <= 390 ? [] : [`the page is ${s.wide} pixels wide: ${s.widest.join("; ")}`]), ...(v.outcome === "valid" ? [] : ["not valid"])],
});
server.close();
process.exit(failed ? 1 : 0);
