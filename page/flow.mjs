// Many certificates as one figure (docs/HOSTED_PAGE.md, section 14): each file, what outside its issuer fixes its time,
// and the verifier's answer. Every line is one file of the reader's own; before any is checked the figure is empty.
import { el } from "./common.mjs";

const svg = (tag, attrs, ...kids) => {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  e.append(...kids);
  return e;
};
const INK = "#112037", MUTED = "#52647a", BLUE = "#184ce5";
const TIMES = [["Bitcoin", "Bitcoin"], ["Time-stamping authorities", "Time stamps"], ["Nobody but the issuer yet", "Only the issuer"], ["Could not be checked", "Not checked"]];
const ANSWERS = [["valid", "Valid", "#007d78"], ["indeterminate", "Not settled", "#8a5a00"], ["invalid", "Not valid", "#a3282a"], ["unread", "Not read", "#7452cb"]];

export function flow(box, read) {
  const NOTHING = "Give this page your certificates. Each becomes one line here, as it is checked.";
  let rows = [], total = 0, near = null;
  function draw() {
    const small = box.clientWidth < 560, W = small ? 420 : 860, H = small ? 400 : 620, top = 58, foot = 18, font = small ? 12 : 14;
    const X = small ? [24, 176, 316] : [70, 410, 690], space = H - top - foot;
    const n = total || 40, y0 = (i) => top + ((i + 0.5) / n) * space;
    const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": total ? `${rows.length} of ${total} files checked. The table below says the same.` : "No file has been checked yet." });
    const word = (x, y, text, more = {}) => svg("text", { x, y, fill: MUTED, "font-size": font, ...more }, text);
    [["Your files", total], ["What fixes the time", null], ["Answer", null]].forEach(([name, count], i) => root.append(
      word(X[i], 24, count ? `${count.toLocaleString("en-GB")} ${count === 1 ? "file" : "files"}` : name, { fill: [ "#1a75b0", "#7452cb", "#007d78"][i], "font-weight": 620, "text-anchor": i || small ? (i === 2 && small ? "start" : i ? "middle" : "start") : "middle" }),
      svg("line", { x1: X[i], x2: X[i], y1: top - 12, y2: H - foot + 6, stroke: "#d5dfe9" })));
    // Each group stands in its own band. Within it a file keeps its place, so that lines cross as little as they can.
    const band = (list, k) => { const h = space / list.length; return [top + k * h, h]; };
    const place = (list, k, i, of) => { const [y, h] = band(list, k); return y + h * 0.5 + (of > 1 ? (i / (of - 1) - 0.5) * Math.min(h * 0.62, of * 7) : 0); };
    const lines = svg("g", { fill: "none" }), dots = svg("g", {}), names = svg("g", {});
    for (let i = 0; i < n; i++) dots.append(svg("circle", { cx: X[0], cy: y0(i), r: Math.max(1.4, Math.min(4, (space / n) * 0.36)), fill: total ? "#1a75b0" : "#fff", stroke: total ? "none" : "#b4c4d8" }));
    const inTime = TIMES.map(([t]) => rows.filter((r) => r.outcome !== "unread" && r.time === t));
    const inAnswer = ANSWERS.map(([o]) => rows.filter((r) => r.outcome === o));
    rows.forEach((r, i) => {
      const a = ANSWERS.findIndex(([o]) => o === r.outcome), t = inTime.findIndex((l) => l.includes(r));
      if (a < 0) return;
      const end = place(ANSWERS, a, inAnswer[a].indexOf(r), inAnswer[a].length), tone = near === r ? BLUE : ANSWERS[a][2];
      const bend = (xa, ya, xb, yb) => `C${(xa + xb) / 2} ${ya} ${(xa + xb) / 2} ${yb} ${xb} ${yb}`;
      let d = `M${X[0]} ${y0(i)}`;
      if (t >= 0) { const mid = place(TIMES, t, inTime[t].indexOf(r), inTime[t].length); d += bend(X[0], y0(i), X[1], mid) + bend(X[1], mid, X[2], end); dots.append(svg("circle", { cx: X[1], cy: mid, r: 2.6, fill: "#7452cb" })); }
      else d += bend(X[0], y0(i), X[2], end);
      const line = svg("path", { d, stroke: tone, "stroke-width": near === r ? 3.5 : 1.5, opacity: near && near !== r ? 0.25 : near === r ? 1 : 0.6, "data-file": i });
      if (near === r) lines.append(line); else lines.prepend(line);
      dots.append(svg("circle", { cx: X[2], cy: end, r: 3.4, fill: tone }));
    });
    TIMES.forEach(([, short], k) => {
      const [y, h] = band(TIMES, k), count = inTime[k].length;
      names.append(svg("rect", { x: X[1] - (small ? 50 : 66), y: y + 3, width: small ? 100 : 132, height: font * 1.7, rx: 4, fill: "#f7f9fc" }),
        word(X[1], y + font * 1.25, count ? `${short} ${count}` : short, { "text-anchor": "middle", ...(count ? { fill: INK, "font-weight": 620 } : {}) }));
      if (!count) dots.append(svg("circle", { cx: X[1], cy: y + h / 2, r: 4, fill: "#fff", stroke: "#b4c4d8" }));
    });
    ANSWERS.forEach(([, name, tone], k) => {
      const [y, h] = band(ANSWERS, k), count = inAnswer[k].length;
      names.append(svg("text", { x: X[2] + 14, y: y + h / 2 + (small ? 4 : 2), "font-size": small ? 20 : 30, "font-weight": 540, "letter-spacing": "-.04em", fill: count ? tone : "#a9b8ca" }, String(count)),
        word(X[2] + 14, y + h / 2 + (small ? 20 : 24), name, count ? { fill: INK } : {}));
      if (!count) dots.append(svg("circle", { cx: X[2], cy: y + h / 2, r: 4, fill: "#fff", stroke: "#b4c4d8" }));
    });
    root.append(lines, dots, names);
    root.addEventListener("pointermove", (e) => {
      const b = root.getBoundingClientRect(), i = Math.floor((((e.clientY - b.top) * H) / b.height - top) / (space / n));
      const r = rows[i] || null;
      if (r && r !== near && ((e.clientX - b.left) * W) / b.width < X[1] - 60) { near = r; draw(); }
    });
    box.replaceChildren(root);
    read.replaceChildren(...(near ? [el("strong", { text: near.name }), el("span", { text: `: ${near.word}.${near.time ? ` Time: ${near.time.charAt(0).toLowerCase() === "b" ? near.time : near.time.toLowerCase()}.` : ""}` })]
      : [el("span", { text: total ? rows.length ? "Point at a file on the left to follow it. Where a line skips the middle, the file is not valid, or it or its signature could not be read, so nothing is said of its time." : "Press Check to begin." : NOTHING })]));
  }
  draw();
  let seen = box.clientWidth;
  new ResizeObserver(() => { if (box.clientWidth !== seen) { seen = box.clientWidth; draw(); } }).observe(box);
  return (files, checked = []) => { total = files; rows = checked; near = null; draw(); };
}
