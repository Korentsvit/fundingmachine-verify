// What the Ledger's answers about a certificate's keys mean (page/certificates.mjs, docs/HOSTED_PAGE.md section 12.4),
// one rule at a time and without a browser:
//
//   node keys_test.mjs REPO
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const repo = resolve(process.argv[2]);
globalThis.fetch = async () => new Response("{}"); // common.mjs reads its site.json as it loads; nothing here asks for more
const { askAbout, changesAfterSigning, fixedAt } = await import(pathToFileURL(join(repo, "page", "certificates.mjs")).href);
let failed = 0;
const want = (ok, text) => { if (!ok) { failed += 1; console.log(`FAIL ${text}`); } };

const T = (h, m = 0) => `2026-10-16T${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:00.000Z`;
const active = { status: "active", until: null }, retired = (until) => ({ status: "retired", until });
const leaked = (compromised_at, until = compromised_at) => ({ status: "compromised", until, compromised_at });
async function answer(keys, { issued = T(12), earlier = [], fixed = null } = {}) {
  const asked = [];
  const said = await askAbout(async (did) => { asked.push(did); return keys[did]; }, "new", issued, earlier, fixed);
  const worst = said.find((x) => x[1] === "No.") || said.find((x) => !x[0]) || said[0];
  return { word: worst[1], text: said.map((x) => x[2]).join(" "), asked: asked.join() };
}
const old = { did: "old", handed_over_at: T(10), compromised_at: null };
for (const [what, keys, given, word, text, asked] of [
  ["one key, in use", { new: active }, {}, "Yes.", /signs with it today/, "new"],
  ["one key, not the Ledger's", { new: null }, { earlier: [old] }, "No.", /did not make this key/, "new"],
  ["replaced since, and anchored while in use", { new: retired(T(14)) }, { fixed: T(12, 5) }, "Yes.", /what the key's holder wrote/, "new"],
  ["replaced since, anchored within a day of it", { new: retired(T(14)) }, { fixed: "2026-10-17T14:00:00.000Z" }, "Yes.", /still counts/, "new"],
  ["the forged case: an old key, a root dated back, a real anchor made later", { new: retired(T(14)) }, { fixed: "2026-10-17T14:00:01.000Z" }, "Take care.", /nothing outside shows that this record existed while the key was in use/, "new"],
  ["the same behind a handover", { new: active, old: retired(T(10)) }, { earlier: [old], fixed: "2026-10-18T00:00:00Z" }, "Take care.", /signed this hour's root on 2026-10-16 10:00 UTC, and the first proof from outside is later/, "new,old"],
  ["replaced since, with nothing from outside", { new: retired(T(14)) }, {}, "Take care.", /nothing outside the issuer shows/, "new"],
  ["not anchored yet, handed over to a key in use", { new: active, old: retired(T(10)) }, { earlier: [old] }, "Yes.", /also made the earlier key/, "new,old"],
  ["handed over after the key had stopped", { new: active, old: retired(T(9, 59)) }, { earlier: [old], fixed: T(9, 5) }, "Take care.", /signed the next one in later/, "new,old"],
  ["the same instant written otherwise", { new: active, old: retired("2026-10-16T12:00:00+02:00") }, { earlier: [old], fixed: T(9, 5) }, "Yes.", /./, "new,old"],
  ["the certificate knows an earlier leak than the Ledger", { new: active, old: leaked(T(11)) }, { earlier: [{ ...old, compromised_at: T(10) }], fixed: T(9, 5) }, "No.", /recorded on 2026-10-16 10:00 UTC/, "new,old"],
  ["the Ledger knows an earlier leak than the certificate", { new: active, old: leaked(T(9, 30)) }, { earlier: [{ ...old, compromised_at: T(11) }], fixed: T(9, 5) }, "No.", /recorded on 2026-10-16 09:30 UTC/, "new,old"],
  ["the certificate names a leak the Ledger does not", { new: active, old: retired(T(10)) }, { earlier: [{ ...old, compromised_at: T(11) }], fixed: T(9, 5) }, "Take care.", /leaked/, "new,old"],
  ["a doubt does not end the questions: a later key is not the Ledger's", { new: active, old: leaked(T(11)), next: null }, { earlier: [old, { did: "next", handed_over_at: T(11), compromised_at: null }], fixed: T(9, 5) }, "No.", /did not make an earlier key/, "new,old,next"],
  ["nor does a doubt about the issuer's own", { new: retired(T(11)), old: null }, { earlier: [old], fixed: T(9, 5) }, "No.", /did not make an earlier key/, "new,old"],
]) {
  const got = await answer(keys, given);
  want(got.word === word && text.test(got.text) && got.asked === asked, `${what}: ${JSON.stringify(got)}`);
}

// The outside time: the earliest proof that held, and nothing from one that did not.
const verdict = (...held) => ({ checks: [["certificate.rfc3161.0"], ["certificate.rfc3161.1"], ["certificate.opentimestamps"]].map(([id]) => ({ id, status: held.includes(id.split(".").slice(1).join(".")) ? "pass" : "not_checked" })) });
const cert = { tokens: [T(9, 10), T(9, 5)] };
const real = readFileSync(join(repo, "verdicts", "certificates", "2026-10-17T2110Z", "headers.txt"), "utf8");
want(fixedAt(verdict("rfc3161.0", "rfc3161.1"), cert, "") === T(9, 5), "the earlier token is not taken");
want(fixedAt(verdict("rfc3161.0"), cert, "") === T(9, 10), "a token that was not checked is taken");
want(fixedAt(verdict(), cert, real) === null, "a time with no proof that held");
want(fixedAt(verdict("opentimestamps"), cert, "# note\n" + real.split("\n").filter((l) => l.startsWith("971901 ")).join("\n")) === "2026-10-17T19:55:21.000Z", "the block's own time is not read");

// The changes made after a signature: one of each kind of answer, and the older contract, which has no place for one.
const { events } = JSON.parse(readFileSync(join(repo, "tools", "pyodide", "page", "changed", "events.json"), "utf8"));
const after = changesAfterSigning(events, 15);
want(JSON.stringify(after.signed) === "[4,15]" && after.later === 0, `signatures ${JSON.stringify(after.signed)}`);
want(JSON.stringify(after.changes.map((c) => [c.seq, c.reason.split(":")[0], c.note])) === JSON.stringify([[7, "No reason was asked for after signing", false], [8, "No reason was asked for after signing", false],
  [11, "Not known", false], [12, "Asked, and none was given", false], [13, "Another reason", true], [14, "The funder asked for it", false]]), JSON.stringify(after.changes));
want(after.changes[1].what === "A source was detached: it was superseded", after.changes[1].what);
want(after.reasons.reduce((n, r) => n + r[1], 0) === 6, "the counts do not add up");
const strange = { ...events[13], seq: 999 };
for (const [what, list, later] of [["an event with a later number among the covered ones", [...events.slice(0, 8), strange, ...events.slice(8)], 1],
  ["something that is no event", [...events.slice(0, 8), null, "x", { type: "edit.insert" }, ...events.slice(8)], 0]]) {
  const got = changesAfterSigning(list, 15);
  want(got && JSON.stringify(got.changes) === JSON.stringify(after.changes) && got.later === later, `${what}: ${JSON.stringify(got)}`);
}
for (const [what, list] of [["a repeated number", [...events, events[13]]], ["a missing one", events.filter((e) => e.seq !== 9)], ["two changed round", [events[1], events[0], ...events.slice(2)]]])
  want(changesAfterSigning(list, 15) === null, `${what}: a list all the same`);
const first = changesAfterSigning(events, 4); // a certificate about the first signature
want(first.signed.length === 1 && !first.changes.length && first.later === 11, `later events are read as part of an earlier certificate: ${JSON.stringify(first)}`);
console.log(failed ? `${failed} failed` : "ok   the Ledger's answers about keys, and the reasons for later changes, rule by rule");
process.exit(failed ? 1 : 0);
