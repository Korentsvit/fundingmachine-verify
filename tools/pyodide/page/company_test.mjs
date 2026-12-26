// What a company's own DNS records say of a certificate's key (page/company.mjs, docs/HOSTED_PAGE.md section 15), one rule
// at a time and without a browser:
//
//   node company_test.mjs REPO
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const { RESOLVERS, answerFor, domainOf, keysIn, listedAt, readList, recordFor, txtAt } = await import(pathToFileURL(join(resolve(process.argv[2]), "page", "company.mjs")).href);
let failed = 0;
const want = (ok, text) => { if (!ok) { failed += 1; console.log(`FAIL ${text}`); } };

for (const [typed, host] of [["company.com", "company.com"], [" https://www.Company.com/about?x=1 ", "company.com"], ["jane@company.co.uk", "company.co.uk"], ["jane.doe@company.com", "company.com"],
  ["mail.company.com", "mail.company.com"], ["company.com.", "company.com"], ["bücher.example", "xn--bcher-kva.example"], ["www.com", "www.com"], ["http://company.com:8080", "company.com"]]) {
  const got = (() => { try { return domainOf(typed); } catch (e) { return `refused: ${e.message}`; } })();
  want(got === host, `${typed} is read as ${got}`);
}
for (const typed of ["", "company", "two words.com", "127.0.0.1", "[::1]", "https://company.com@other.example", "a@b@company.com", "company.com@evil.example", "company.com#@evil.example", "company.com?@evil.example", "company.com\\@evil.example", "_x.company.com", "-a.com", "javascript:alert(1)", `${"a".repeat(64)}.com`, `${"a.".repeat(120)}com`]) {
  let got = null;
  try { got = domainOf(typed); } catch { /* refused, as it must be */ }
  want(got === null, `${typed.slice(0, 40)} is taken as ${got}`);
}

const A = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH", B = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
want(keysIn([recordFor(A), "v=spf1 -all", ` ${recordFor(B)} `, recordFor(A)]).keys.join() === `${A},${B}`, "two keys among other records");
for (const bad of [`ledger-key=${A}x`, "ledger-key=", `ledger-key=did:key:z6Mk${"0".repeat(44)}`, `ledger-key=${A} ${B}`, `ledger-key: ${A}`, A]) want(!keysIn([bad]).keys.length, `${bad} is taken as a key`);

const zone = (first, second = first) => async (name, [host]) => {
  want(name === "_provenance-ledger.company.com", `asked for ${name}`);
  const list = host === RESOLVERS[0][0] ? first : second;
  if (list instanceof Error) throw list;
  return list;
};
for (const [what, ask, outcome] of [["both show it", zone([recordFor(A)]), "listed"], ["it stands beside an earlier key", zone([recordFor(B), recordFor(A)]), "listed"],
  ["only another key", zone([recordFor(B)]), "other"], ["nothing", zone([]), "none"], ["only a record that cannot be read", zone(["ledger-key=soon"]), "none"],
  ["one resolver shows it", zone([recordFor(A)], []), "disagree"], ["one resolver fails, the other shows it", zone([recordFor(A)], new Error("down")), "unasked"],
  ["one resolver fails, the other shows nothing", zone(new Error("down"), []), "unasked"]]) {
  const got = await listedAt("company.com", A, ask);
  want(got.outcome === outcome, `${what}: ${JSON.stringify(got)}`);
}

const reply = (body, status = 200) => { globalThis.fetch = async () => new Response(typeof body === "string" ? body : JSON.stringify(body), { status }); };
const records = async () => { try { return JSON.stringify(await txtAt("_provenance-ledger.company.com", RESOLVERS[0])); } catch (e) { return `error: ${e.message}`; } };
const txt = (data, type = 16) => ({ name: "x", type, TTL: 60, data });
for (const [what, body, status, expected] of [
  ["quoted, and split in two", { Status: 0, Answer: [txt('"ledger-key=did:" "key:z6"')] }, 200, /^\["ledger-key=did:key:z6"\]$/],
  ["without quotes", { Status: 0, Answer: [txt("ledger-key=x")] }, 200, /^\["ledger-key=x"\]$/],
  ["reached through another name", { Status: 0, Answer: [txt("elsewhere.example.", 5), txt('"a"')] }, 200, /^\["a"\]$/],
  ["no such name", { Status: 3 }, 200, /^\[\]$/], ["no record of this type", { Status: 0 }, 200, /^\[\]$/],
  ["the company's servers fail", { Status: 2 }, 200, /^error: dns.google gave no full answer \(DNS status 2\)$/],
  ["cut short", { Status: 0, TC: true, Answer: [] }, 200, /^error/], ["refused", "no", 429, /^error: dns.google gave no full answer \(HTTP 429\)$/],
  ["another shape", { Status: 0, Answer: "x" }, 200, /^error/], ["null", "null", 200, /^error/], ["not JSON", "<html>", 200, /^error/]]) {
  reply(body, status);
  const got = await records();
  want(expected.test(got), `${what}: ${got}`);
}
// A funder's own list against the files in the table.
const FILES = ["acme.pdf", "in/bolt.pdf", "in/twin.pdf", "out/twin.pdf", "a, b.json", "acme.json"];
for (const [what, text, expected, wrong, files = FILES] of [
  ["from a spreadsheet, in any order", "in/bolt.pdf\tbolt.example\r\nacme.pdf\thttps://www.acme.example/", { 0: "acme.example", 1: "bolt.example" }, []],
  ["without the folder or the ending, in any case", "BOLT\tbolt.example", { 1: "bolt.example" }, []],
  ["commas, quotes and a comma in the name", '"a, b.json","ab.example"\nacme.pdf;acme.example', { 0: "acme.example", 4: "ab.example" }, []],
  ["names still without an address", "acme.pdf\t\nin/bolt.pdf\n\n", {}, []],
  ["a name two files have", "twin.pdf\ttwin.example\nacme\tacme.example", {}, [/^1 could mean several files/, /^2 could mean several files/]],
  ["the same name in full", "out/twin.pdf\ttwin.example", { 3: "twin.example" }, []],
  ["a file that is not there", "other.pdf\tother.example", {}, [/^1 names no certificate/]],
  ["two addresses for one file", "acme.pdf\tacme.example\nacme.pdf\tevil.example\nacme.pdf\tacme.example", {}, [/^2 gives a file a second address/, /^3 gives a file a second address/]],
  ["the same line twice", "acme.pdf\tacme.example\nacme.pdf\twww.acme.example", { 0: "acme.example" }, []],
  ["no address", "acme.pdf\tAcme Limited\nacme.pdf acme.example", {}, [/^1 type one web address/, /^2 .*has no comma or tab/]],
  ["an address made to look like another", "acme.pdf\tacme.com@evil.example", {}, [/^1 /]],
  ["another applicant's folder", "company-a/certificate.pdf\ta.example", {}, [/^1 names no certificate/], ["company-b/certificate.pdf"]],
  ["a folder the table does not show", "a/certificate.pdf\ta.example", {}, [/^1 names no certificate/], ["certificate.pdf"]],
  ["the end of a path, whole folders only", "b/certificate.pdf\tb.example\nompany-b/certificate.pdf\tx.example", { 0: "b.example" }, [/^2 names no certificate/], ["call/b/certificate.pdf", "call/company-b/certificate.pdf"]],
  ["a longer path, from Windows", "C:\\Calls\\2026\\b\\certificate.pdf\tb.example", { 1: "b.example" }, [], ["2026/a/certificate.pdf", "2026/b/certificate.pdf"]],
  ["a comma in a name without an address", "Smith, John.pdf\nSmith, John", {}, [], ["Smith.pdf", "Smith, John.pdf"]],
  ["the same, and that file is not here", "Smith, John.pdf", {}, [/^1 ends with a file's name/], ["Smith.pdf"]],
  ["empty columns at the end", "acme.pdf\tacme.example\t\t \nin/bolt.pdf,bolt.example,,", { 0: "acme.example", 1: "bolt.example" }, []]]) {
  const got = readList(text, files), said = got.wrong.map((w) => `${w.line} ${w.why}`);
  want(JSON.stringify(Object.fromEntries([...got.found].sort((p, q) => p[0] - q[0]))) === JSON.stringify(expected), `${what}: ${JSON.stringify([...got.found])}`);
  want(said.length === wrong.length && wrong.every((re, i) => re.test(said[i])), `${what}: ${said.join(" | ")}`);
}
for (const [outcome, good] of [["listed", true], ["none", true], ["other", false], ["disagree", false], ["unasked", false]]) want(answerFor("company.com", { outcome, others: 1 })[0] === good, `${outcome} is told as ${!good}`);
console.log(failed ? `${failed} failed` : "ok   a company's own record of its key, rule by rule");
process.exit(failed ? 1 : 0);
