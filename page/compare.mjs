// Compares two texts word by word (docs/HOSTED_PAGE.md, section 13): the text a certificate covers, and the application
// as the reader received it. Pure functions with no page and no network, so tools/pyodide/page/compare_test.mjs can hold
// them to their properties outside a browser.

// Characters word processors and PDF readers put in place of one another. Nothing else is folded: capital letters,
// accents, superscripts, digits and punctuation all count.
const FOLDS = new Map(Object.entries({
  "\u2018": "'", "\u2019": "'", "\u201a": "'", "\u201b": "'", "\u201c": '"', "\u201d": '"', "\u201e": '"', "\u201f": '"',
  "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-", "\u2015": "-", "\u2212": "-", "\u2026": "...",
  "\ufb00": "ff", "\ufb01": "fi", "\ufb02": "fl", "\ufb03": "ffi", "\ufb04": "ffl", "\ufb05": "st", "\ufb06": "st",
}));
const INVISIBLE = /[\u00ad\u200b-\u200e\u2060-\u2064\ufeff]/gu;
// These change the order in which characters are shown, so "12" can be read as "21". They count as part of their word.
const TURNS = /[\u061c\u200f\u202a-\u202e\u2066-\u2069]/gu;
const BULLET = /^[\u2022\u25e6\u25aa\u25ab\u2023\u25cf\u25cb\u25a0\u25a1\uf0b7]+$/u;
// A dash before a letter at the start of a line is a list's, unless a figure stands in the next three words, over a
// line's end too: in "- EUR 5 m" it can be a minus, so there it counts.
const DASHED = /(?<=^|[\v\f])[^\S\n\r\u2028\u2029\v\f]*[-\u2010-\u2015](?=\s+\p{L})(?!(?:\s+\S+){0,2}\s+\S*\p{N})/gmu;
// A word is a run without white space. Scripts written without spaces are taken character by character.
const WORD = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Thai}\p{Script=Lao}\p{Script=Khmer}]|[^\s\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Thai}\p{Script=Lao}\p{Script=Khmer}]+/gu;
const PARTS = new RegExp(`\\r\\n|[\\n\\r\\u2028\\u2029\\v\\f]|${WORD.source}`, "gu"); // the ends of lines, and the words between them

export const fold = (s) => [...s.normalize("NFC").replace(INVISIBLE, "")].map((c) => FOLDS.get(c) ?? c).join("");

// The words of a text: what is shown, what is compared, the line each stands on, and whether a list's dash was left
// out before it: that is shown, and not compared.
export function words(text) {
  const out = [];
  const dashes = new Set([...text.matchAll(DASHED)].map((m) => m.index + m[0].length - 1));
  let invisible = 0, turned = 0, line = 0, dashed = false;
  for (const { 0: raw, index } of text.matchAll(PARTS)) {
    if (/^\s/.test(raw)) { line += 1; continue; }
    if (dashes.has(index)) { dashed = true; continue; }
    invisible += (raw.match(INVISIBLE) || []).length;
    turned += (raw.match(TURNS) || []).length;
    const key = fold(raw);
    if (!key || BULLET.test(key)) continue;
    out.push({ raw: (dashed ? "- " : "") + raw.replace(INVISIBLE, "").replace(TURNS, "[turns the text round]"), key, line, dashed });
    dashed = false;
  }
  return { list: out, invisible, turned };
}

// Text copied out of a PDF breaks words at the end of a line. A break is closed only into a word the other text has,
// and a hyphen is dropped only between two letters: "10-" and "20" are not 1020.
export function mendBreaks(list, known) {
  const out = [];
  let mended = 0;
  for (let i = 0; i < list.length; i++) {
    const a = list[i], b = list[i + 1];
    if (b && b.line === a.line + 1 && a.key.length > 1 && a.key.endsWith("-") && !known.has(a.key)) {
      const whole = [/\p{L}-$/u.test(a.key) && /^\p{L}/u.test(b.key) ? a.key.slice(0, -1) + b.key : null, a.key + b.key].find((k) => known.has(k));
      if (whole) { out.push({ raw: (a.dashed ? "- " : "") + whole, key: whole, line: b.line, dashed: a.dashed }); mended += 1; i += 1; continue; }
    }
    out.push(a);
  }
  return { list: out, mended };
}

const LIMIT = 1500; // the most edits searched for between two anchors before the stretch counts as replaced
// Myers' shortest edit script over a[a0,a1) and b[b0,b1), as pairs of equal positions; null when it takes over LIMIT edits.
function shortest(a, b, a0, a1, b0, b1) {
  const n = a1 - a0, m = b1 - b0, max = Math.min(n + m, LIMIT);
  const v = new Int32Array(2 * max + 3), trace = [], o = max + 1;
  for (let d = 0; d <= max; d++) {
    trace.push(v.slice(o - d - 1, o + d + 2));
    for (let k = -d; k <= d; k += 2) {
      let x = k === -d || (k !== d && v[o + k - 1] < v[o + k + 1]) ? v[o + k + 1] : v[o + k - 1] + 1;
      while (x < n && x - k < m && a[a0 + x] === b[b0 + x - k]) x += 1;
      v[o + k] = x;
      if (x < n || x - k < m) continue;
      const pairs = [];
      let y = x - k;
      for (let e = d; e >= 0; e--) {
        const was = trace[e], at = (kk) => was[kk + e + 1], kk = x - y;
        const from = kk === -e || (kk !== e && at(kk - 1) < at(kk + 1)) ? kk + 1 : kk - 1;
        const px = e ? at(from) : 0, py = e ? px - from : 0;
        while (x > px && y > py && a[a0 + x - 1] === b[b0 + y - 1]) { x -= 1; y -= 1; pairs.push([a0 + x, b0 + y]); }
        x = px; y = py;
      }
      return pairs.reverse();
    }
  }
  return null;
}
// Where a run of k words stands exactly once in both stretches, in the longest order both share.
function anchors(a, b, a0, a1, b0, b1, k) {
  const seen = new Map();
  const gram = (s, i) => (k === 1 ? s[i] : s.slice(i, i + k).join(" "));
  for (let i = a0; i + k <= a1; i++) { const g = gram(a, i), e = seen.get(g); if (e) e.a = -1; else seen.set(g, { a: i, b: null }); }
  for (let j = b0; j + k <= b1; j++) { const e = seen.get(gram(b, j)); if (e) e.b = e.b === null ? j : -1; }
  const both = [...seen.values()].filter((e) => e.a >= 0 && e.b !== null && e.b >= 0).sort((p, q) => p.a - q.a);
  const tails = [];
  for (const e of both) {
    let lo = 0, hi = tails.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (tails[mid].b < e.b) lo = mid + 1; else hi = mid; }
    e.prev = lo ? tails[lo - 1] : null;
    tails[lo] = e;
  }
  const out = [];
  for (let e = tails[tails.length - 1]; e; e = e.prev) out.push([e.a, e.b]);
  return out.reverse();
}
// The pairs of positions that hold the same word, rising in both texts.
function align(a, b) {
  const pairs = [], work = [[0, a.length, 0, b.length]];
  while (work.length) {
    let [a0, a1, b0, b1] = work.pop();
    while (a0 < a1 && b0 < b1 && a[a0] === b[b0]) pairs.push([a0++, b0++]);
    while (a0 < a1 && b0 < b1 && a[a1 - 1] === b[b1 - 1]) pairs.push([--a1, --b1]);
    if (a0 === a1 || b0 === b1) continue;
    let split = anchors(a, b, a0, a1, b0, b1, 4);
    if (!split.length) {
      const exact = shortest(a, b, a0, a1, b0, b1);
      if (exact) { pairs.push(...exact); continue; }
      split = anchors(a, b, a0, a1, b0, b1, 1);
    }
    if (!split.length) continue;
    let [pa, pb] = [a0, b0];
    for (const [i, j] of split) {
      if (i < pa || j < pb) continue; // inside the run of the anchor before
      work.push([pa, i, pb, j]);
      pairs.push([i, j]);
      [pa, pb] = [i + 1, j + 1];
    }
    work.push([pa, a1, pb, b1]);
  }
  return pairs.sort((p, q) => p[0] - q[0]);
}
function blocks(pairs, n, m) {
  const out = [];
  let [i, j] = [0, 0];
  for (const [x, y] of [...pairs, [n, m]]) {
    if (x > i || y > j) out.push({ same: false, a: [i, x], b: [j, y] });
    if (x === n && y === m) break;
    const last = out[out.length - 1];
    if (last && last.same) { last.a[1] = x + 1; last.b[1] = y + 1; } else out.push({ same: true, a: [x, x + 1], b: [y, y + 1] });
    [i, j] = [x + 1, y + 1];
  }
  return out;
}
const size = (r) => r[1] - r[0];
// One or two words that agree by chance between two long rewritten stretches belong to the rewriting.
function settle(list) {
  const big = (x) => x && !x.same && size(x.a) + size(x.b) >= 8;
  const out = [];
  for (let i = 0; i < list.length; i++) {
    const last = out[out.length - 1];
    if (list[i].same && size(list[i].a) <= 2 && big(last) && big(list[i + 1])) {
      last.a[1] = list[i + 1].a[1]; last.b[1] = list[i + 1].b[1]; i += 1;
    } else out.push({ ...list[i], a: [...list[i].a], b: [...list[i].b] });
  }
  return out;
}
// A stretch only one text has can often stand one word earlier or later just as well ("The ... The"). It is put where it
// starts a line, so that a whole paragraph is one difference and not two halves.
function slide(list, side, keys, placed) {
  const starts = (i) => i === 0 || placed[i].line !== placed[i - 1].line;
  for (let q = 0; q < list.length; q++) {
    const x = list[q], before = list[q - 1], after = list[q + 1], o = side === "a" ? "b" : "a";
    if (x.same || size(x[o]) || starts(x[side][0])) continue;
    const [from, to] = x[side];
    let by = 0;
    for (let k = 1; before && k <= size(before[side]) && keys[from - k] === keys[to - k]; k++) if (starts(from - k)) { by = -k; break; }
    for (let k = 1; !by && after && k <= size(after[side]) && keys[from + k - 1] === keys[to + k - 1]; k++) if (starts(from + k)) by = k;
    if (!by) continue;
    x[side] = [from + by, to + by];
    x[o] = [x[o][0] + by, x[o][1] + by];
    if (before) { before.a[1] += by; before.b[1] += by; } else list.unshift({ same: true, a: [0, by], b: [0, by] });
    if (after) { after.a[0] += by; after.b[0] += by; } else list.push({ same: true, a: [x.a[1], x.a[1] - by], b: [x.b[1], x.b[1] - by] });
  }
  return list.filter((x) => size(x.a) || size(x.b));
}
const RUN = 8; // the shortest run of words that counts as moved
// Runs missing from their place that stand, word for word, among the words added somewhere else.
function moves(list, a, b) {
  const freeA = new Uint8Array(a.length), freeB = new Uint8Array(b.length), found = [];
  for (const x of list) if (!x.same) { freeA.fill(1, ...x.a); freeB.fill(1, ...x.b); }
  const at = new Map();
  const gram = (s, free, i) => { for (let q = 0; q < RUN; q++) if (!free[i + q]) return null; return s.slice(i, i + RUN).join(" "); };
  for (let j = 0; j + RUN <= b.length; j++) { const g = gram(b, freeB, j); if (g) { const l = at.get(g) || []; if (l.length < 20) l.push(j); at.set(g, l); } }
  for (let i = 0; i + RUN <= a.length; i++) {
    const g = gram(a, freeA, i);
    let best = null;
    for (const j of (g && at.get(g)) || []) {
      let len = 0;
      while (i + len < a.length && j + len < b.length && freeA[i + len] && freeB[j + len] && a[i + len] === b[j + len]) len += 1;
      if (len >= RUN && (!best || len > best.len)) best = { j, len };
    }
    if (!best) continue;
    freeA.fill(0, i, i + best.len);
    freeB.fill(0, best.j, best.j + best.len);
    found.push({ a: [i, i + best.len], b: [best.j, best.j + best.len] });
    i += best.len - 1;
  }
  return { found, freeA, freeB };
}
const LOOKS = new Map([..."\u0430a\u0435e\u043eo\u0440p\u0441c\u0445x\u0443y\u0456i\u0455s\u0458j\u0410A\u0412B\u0415E\u041aK\u041cM\u041dH\u041eO\u0420P\u0421C\u0422T\u0425X\u03bfo\u0391A\u0392B\u0395E\u0397H\u0399I\u039aK\u039cM\u039dN\u039fO\u03a1P\u03a4T\u03a7X\u03bdv".matchAll(/(.)(.)/gu)].map((m) => [m[1], m[2]]));
const looks = (s) => [...s.normalize("NFKC")].map((c) => LOOKS.get(c) ?? c).join("");
const runs = (free, [from, to]) => {
  const out = [];
  for (let i = from; i < to; i++) if (free[i]) { const l = out[out.length - 1]; if (l && l[1] === i) l[1] = i + 1; else out.push([i, i + 1]); }
  return out;
};

// `certified` and `received` as text. The answer counts words and lists every difference, each once:
//   changed  certified words replaced by others      missing  certified words not found anywhere
//   inside   words added within the certified text   outside  words added around it, such as a form's own questions
//   moved    eight or more certified words in a row, word for word, in another place
export function compare(certified, received) {
  const A = words(certified), known = new Set(A.list.map((w) => w.key));
  const R = words(received), B = mendBreaks(R.list, known);
  const [aw, bw] = [A.list, B.list];
  const [a, b] = [aw.map((w) => w.key), bw.map((w) => w.key)];
  let list = settle(blocks(align(a, b), a.length, b.length));
  list = slide(slide(list, "a", a, aw), "b", b, bw);
  const { found, freeA, freeB } = moves(list, a, b);
  const differences = found.map((m) => ({ kind: "moved", ...m }));
  const count = { certified: a.length, received: b.length, same: 0, moved: 0, missing: 0, changed: 0, inside: 0, outside: 0 };
  for (const m of found) count.moved += size(m.a);
  for (const x of list) {
    if (x.same) { count.same += size(x.a); continue; }
    const gone = runs(freeA, x.a), come = runs(freeB, x.b);
    if (gone.length === 1 && come.length === 1 && size(gone[0]) === size(x.a) && size(come[0]) === size(x.b)) {
      const alike = a.slice(...x.a).map(looks).join(" ") === b.slice(...x.b).map(looks).join(" ");
      differences.push({ kind: "changed", a: x.a, b: x.b, alike });
      count.changed += size(x.a);
      count.inside += Math.max(0, size(x.b) - size(x.a));
      continue;
    }
    for (const g of gone) { differences.push({ kind: "missing", a: g, b: [x.b[0], x.b[0]] }); count.missing += size(g); }
    for (const c of come) {
      // Within a certified paragraph, or on a line that also holds certified words.
      const [i] = x.a, split = !size(x.a) && i > 0 && i < a.length && aw[i - 1].line === aw[i].line;
      const shared = (c[0] === x.b[0] && c[0] > 0 && bw[c[0] - 1].line === bw[c[0]].line)
        || (c[1] === x.b[1] && c[1] < b.length && bw[c[1] - 1].line === bw[c[1]].line);
      const kind = split || shared ? "inside" : "outside";
      differences.push({ kind, a: [i, i], b: c });
      count[kind] += size(c);
    }
  }
  // A sign before a figure belongs to it: "- 5%" is not "5%", nor "- EUR 5" or "-EUR 5" "EUR 5".
  const digits = (s, r) => s.slice(...r).some((w, i) => /\p{N}/u.test(w) || (/^[-+\u00b1<>\u2264\u2265=~\u2248]/u.test(w) && s.slice(r[0] + i + 1, r[0] + i + 3).some((n) => /\p{N}/u.test(n))));
  for (const d of differences) d.figures = d.kind !== "moved" && d.kind !== "outside" && (digits(a, d.a) || digits(b, d.b));
  differences.sort((p, q) => p.a[0] - q.a[0] || p.b[0] - q.b[0]);
  // A dash left out before a word that the two texts share, but in one of them only: the words after it, for the reader.
  const dashes = [];
  for (const x of [...list.filter((l) => l.same), ...found]) for (let i = 0; i < size(x.a); i++) {
    const [p, q] = [aw[x.a[0] + i], bw[x.b[0] + i]];
    if (p.dashed !== q.dashed) dashes.push({ received: q.dashed, words: bw.slice(x.b[0] + i, x.b[0] + i + 5).map((w) => w.raw).join(" ") });
  }
  const held = count.same + count.moved;
  const outcome = !a.length || !b.length ? "empty" : held < a.length * 0.2 ? "another"
    : count.missing || count.changed || count.inside || count.moved ? "differs" : count.outside ? "contains" : "same";
  return { outcome, count, differences, certified: aw, received: bw, invisible: R.invisible, turned: R.turned, mended: B.mended, dashes };
}

// A table as a CSV file a spreadsheet opens as text: no cell can start a formula.
export function csv(rows) {
  const cell = (v) => { const s = String(v ?? ""); return `"${(/^[\s]*[=+\-@\t\r]/.test(s) ? `'${s}` : s).replace(/"/g, '""')}"`; };
  return `\ufeff${rows.map((r) => r.map(cell).join(",")).join("\r\n")}\r\n`;
}
