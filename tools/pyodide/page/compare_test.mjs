// Holds page/compare.mjs to its properties outside a browser: node compare_test.mjs REPO
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const { compare, csv, fold } = await import(pathToFileURL(join(process.argv[2], "page", "compare.mjs")).href);
let failed = 0;
const want = (ok, text) => { if (!ok) { failed += 1; console.log(`FAIL ${text}`); } };
const said = (r, d) => [r.certified.slice(...d.a).map((w) => w.raw).join(" "), r.received.slice(...d.b).map((w) => w.raw).join(" ")];
const kinds = (r) => r.differences.map((d) => d.kind).join(" ");

const P1 = "The study will enrol 120 adults at 6 sites over 18 months.";
const P2 = "Participants receive 10 mg twice a day, and the dose is not raised after week four of treatment.";
const P3 = "The primary endpoint is the change in total score from baseline to week 12, read by an assessor who is blind to the arm.";
const T = [P1, P2, P3].join("\n");
const cases = [
  ["the same", T, "same", ""],
  ["another layout: lines, spaces, quotes, dashes, soft hyphens", T.replace(/ /g, "\u00a0 ").replace("adults", "ad\u00adults").replace("week four", "week\nfour"), "same", ""],
  ["one figure", T.replace("10 mg", "100 mg"), "differs", "changed"],
  ["a superscript is not the digit", T.replace("120", "12\u2070"), "differs", "changed"],
  ["one word taken out", T.replace("not raised", "raised"), "differs", "missing"],
  ["one word put in", T.replace("Participants receive", "Participants never receive"), "differs", "inside"],
  ["a sentence at the end of a paragraph", T.replace(P1, `${P1} Two sites are not yet open.`), "differs", "inside"],
  ["a form around it", `1. Describe the study\n${P1}\n2. Describe the dose (300 words)\n${P2}\n${P3}\nSigned by the applicant`, "contains", "outside outside outside"],
  ["paragraphs in another order", [P3, P1, P2].join("\n"), "differs", "moved"],
  ["a paragraph taken out", [P1, P3].join("\n"), "differs", "missing"],
  ["a letter that only looks the same", T.replace("dose", "d\u043ese"), "differs", "changed"],
  ["text turned round", T.replace("120", "\u202e021\u202c"), "differs", "changed"],
  ["a figure in turned order, its characters the same", T.replace("120", "\u202e120\u202c"), "differs", "changed"],
  ["a mark that turns what follows, alone", T.replace("120", "\u200f 120"), "differs", "inside"],
  ["another document", "Nothing here was ever in the other text, and nobody would think that it was.", "another", null],
  ["nothing", " \n ", "empty", null],
];
for (const [what, received, outcome, list] of cases) {
  const r = compare(T, received);
  want(r.outcome === outcome && (list === null || kinds(r) === list), `${what}: ${r.outcome}, ${kinds(r)}`);
}
let r = compare(T, T.replace("10 mg", "100 mg"));
want(said(r, r.differences[0]).join("|") === "10|100" && r.differences[0].figures, "the figure that changed is not the difference shown");
want(compare(T, T.replace("dose", "d\u043ese")).differences[0].alike, "a letter that only looks the same is not named");
r = compare("Cannabidiol pharmacokinetics in long-term use", "Cannabidiol pharmaco-\nkinetics in long-\nterm use");
want(r.outcome === "same" && r.mended === 2, `words broken at a line's end: ${r.outcome}, ${r.mended}`);
want(compare("a well known drug", "a well-\nknown drug").outcome === "differs", "a break is closed into a word the certified text does not have");
want(compare("up to 1020 mg", "up to 10-\n20 mg").outcome === "differs", "a hyphen between two figures is dropped");
want(compare("doses of 10-20 mg", "doses of 10-\n20 mg").outcome === "same", "a range broken at a line's end is not joined with its hyphen");
want(compare("the CB1 receptor", "the CB-\n1 receptor").outcome === "differs", "a hyphen between a letter and a figure is dropped");
want(compare("up to 12", "up to \u202e12\u202c").differences.length === 1 && compare("a", "\u202ea").turned === 1, "turned text is not counted");
want(compare("\u5267\u91cf\u4e3a\u5341\u6beb\u514b", "\u5267\u91cf\u4e3a\u767e\u6beb\u514b").count.changed === 1, "a script without spaces is not compared by character");
want(fold("\u201cx\u201d \u2013 \ufb01") === '"x" - fi' && fold("\u00b2") === "\u00b2", "folding");
r = compare("Change of 5% in the arm", "Change of \u2212 5% in the arm");
want(r.outcome === "differs" && r.differences[0].figures, "a minus standing alone before a figure is not named as touching it");
want(compare("Aims\nTo test the dose\nTo test the route", "Aims\n- To test the dose\n\u2013 To test the route").outcome === "same", "the dashes of a list count as words");
want(compare("Change\n5 points", "Change\n- 5 points").outcome === "differs", "a dash before a figure at the start of a line is taken for a list's");
for (const amount of ["EUR 5 m", "x5", "US$ 5", "about EUR 5", "\u20ac5", "(5)", ".5"]) {
  r = compare(`Loss\n${amount}`, `Loss\n- ${amount}`);
  want(r.outcome === "differs" && (amount.startsWith("about") || r.differences[0].figures), `a minus before "${amount}" at the start of a line is lost`);
}
want(compare("Loss\nEUR\n5 m", "Loss\n- EUR\n5 m").outcome === "differs", "a minus is lost when its figure is on the next line");
r = compare("Loss\n-EUR 5 m", "Loss\nEUR 5 m");
want(r.outcome === "differs" && r.differences[0].figures, "a minus written onto a currency is not named as touching a figure");
r = compare("Aims\n- One aim here\nLoss of\nUSD five million", "Aims\n- One aim here\nLoss of\n- USD five million");
want(r.outcome === "same" && r.dashes.length === 1 && r.dashes[0].received && r.dashes[0].words === "- USD five million", "a dash left out in one text only is not named");
r = compare("Loss of\nEUR five million", "Loss of\n- USD five million");
want(r.outcome === "differs" && r.received[r.differences[0].b[0]].raw === "- USD" && r.count.changed === 1, "a dash left out before a changed word is not shown");
want(!compare("- One\n- Two", "\u2013 One\n\u2013 Two").dashes.length, "dashes both texts have are named");
want(csv([["=1+1", 'a"b', " @x", 5]]) === "\ufeff\"'=1+1\",\"a\"\"b\",\"' @x\",\"5\"\r\n", "a cell can start a formula");

// Random edits: the equal words are equal, every word is counted once, and the shape of an edit cannot hide it.
let seed = 7;
const rnd = (n) => { seed = (seed * 1103515245 + 12345) % 2147483648; return Math.floor((seed / 2147483648) * n); };
for (let round = 0; round < 1500; round++) {
  const vocabulary = [5, 60, 2000][round % 3], len = rnd(400);
  const a = Array.from({ length: len }, () => `w${rnd(vocabulary)}${rnd(9) ? "" : "\n"}`);
  const b = [...a];
  for (let e = rnd(12); e > 0; e--) {
    const at = rnd(b.length + 1), n = rnd(30), what = rnd(4);
    if (what === 0) b.splice(at, n);
    else if (what === 1) b.splice(at, 0, ...Array.from({ length: n }, () => `w${rnd(vocabulary)}`));
    else if (what === 2) b.splice(at, 1, `x${rnd(vocabulary)}`);
    else { const cut = b.splice(at, n); b.splice(rnd(b.length + 1), 0, ...cut); }
  }
  const x = compare(a.join(" "), b.join(" ")), c = x.count;
  const ka = x.certified.map((w) => w.key), kb = x.received.map((w) => w.key);
  const usedA = new Uint8Array(ka.length), usedB = new Uint8Array(kb.length);
  for (const d of x.differences) {
    for (let i = d.a[0]; i < d.a[1]; i++) usedA[i] += 1;
    for (let j = d.b[0]; j < d.b[1]; j++) usedB[j] += 1;
    if (d.kind === "moved") want(ka.slice(...d.a).join(" ") === kb.slice(...d.b).join(" "), `round ${round}: moved words differ`);
  }
  const restA = ka.filter((_, i) => !usedA[i]).join(" "), restB = kb.filter((_, j) => !usedB[j]).join(" ");
  want(restA === restB, `round ${round}: what is left as equal is not equal`);
  want(usedA.every((n) => n < 2) && usedB.every((n) => n < 2), `round ${round}: a word is in two differences`);
  want(c.same + c.moved + c.missing + c.changed === ka.length, `round ${round}: the certified words do not add up`);
  want((x.outcome === "same") === (ka.length > 0 && ka.join(" ") === kb.join(" ")), `round ${round}: ${x.outcome}`);
}
const long = Array.from({ length: 60000 }, () => `w${rnd(4000)}`), other = Array.from({ length: 60000 }, () => `v${rnd(4000)}`);
let t = Date.now();
compare(long.join(" "), [...long.slice(30000), ...long.slice(0, 30000)].join(" "));
compare(long.join(" "), other.join(" "));
compare(long.join(" "), Array.from({ length: 60000 }, () => `w${rnd(4000)}`).join(" "));
t = Date.now() - t;
want(t < 30000, `three comparisons of 60,000 words took ${t} ms`);
console.log(failed ? `${failed} failed` : `ok   compare.mjs: ${cases.length} cases, 1,500 random edits, 60,000 words three times in ${t} ms`);
process.exit(failed ? 1 : 0);
