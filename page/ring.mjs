// The anchors as one ring (docs/HOSTED_PAGE.md, section 12.4), from anchors.json, which the build writes from the newest
// committed verdict on the public mirror. A spoke is a day and a cell an hour of it. A thread runs from each anchor to
// the hour of the day in which its first Bitcoin block was made, and a bar outside gives the day's longest wait.
import { $, el, get, site } from "./common.mjs";
import { plural } from "./certificates.mjs";

const svg = (tag, attrs, ...kids) => {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  e.append(...kids);
  return e;
};
const DAY = 86400000, INK = "#112037", MUTED = "#52647a", BLUE = "#184ce5", GROUND = "#f7f9fc";
const MONTHS = ["#1f86c9", "#00857f", "#7452cb"]; // told apart by their labels as well
const dayText = (t, year) => new Date(t).toLocaleDateString("en-GB", { day: "numeric", month: "short", ...(year ? { year: "numeric" } : {}), timeZone: "UTC" });
const monthText = (t) => new Date(t).toLocaleDateString("en-GB", { month: "long", timeZone: "UTC" });
const minuteText = (t) => `${dayText(t, true)}, ${new Date(t).toISOString().slice(11, 16)} UTC`;
const waitText = (m) => (m === null ? "pending" : m < 1 ? "under a minute" : m < 90 ? `${Math.round(m)} minutes` : `${(m / 60).toFixed(1)} hours`);
const hourOf = (t) => (t / DAY - Math.floor(t / DAY)) * 24;
const PLAY = "M7 4V20L20 12Z", PAUSE = "M6 4H10V20H6ZM14 4H18V20H14Z";

export async function ring() {
  const record = JSON.parse(new TextDecoder().decode(await get(site.anchors_file).catch((e) => {
    $("fig-sum").textContent = "The anchors could not be read. Reload the page to try again.";
    throw e;
  })));
  const lights = record.anchors.map((a) => {
    // An hour can be anchored only once it has closed, so it stands at the close.
    const t = Date.parse(a.at) + (a.kind === "hour" ? 3600000 : 0);
    const b = a.height === null ? null : a.block_time * 1000;
    return { ...a, t, b, wait: b === null ? null : Math.max(0, (b - t) / 60000) };
  }).sort((a, b) => a.t - b.t);
  const ofKind = (kind, list = lights) => list.filter((a) => a.kind === kind);
  const first = Math.floor(lights[0].t / DAY);
  const days = Math.floor(lights[lights.length - 1].t / DAY) - first + 1;
  lights.forEach((a) => { a.day = Math.floor(a.t / DAY) - first; });
  const months = [];
  for (let d = 0; d < days; d++) {
    const name = monthText((first + d) * DAY);
    if (!months.length || months[months.length - 1].name !== name) months.push({ name, from: d, to: d });
    months[months.length - 1].to = d;
  }
  const toneOf = (d) => MONTHS[months.findIndex((m) => d <= m.to) % MONTHS.length];
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const box = $("plot"), figure = $("timeline"), slider = $("day");
  let upTo = days - 1, chosen = null, checked = null, timer = null, hour = null, view = null;
  slider.max = String(days - 1);
  slider.value = String(days - 1);

  function summary() {
    const now = lights.filter((a) => a.day <= upTo);
    const sure = now.filter((a) => a.height !== null);
    const blocks = new Set(sure.map((a) => a.height)).size;
    $("fig-sum").textContent = `Up to ${dayText((first + upTo) * DAY, true)}: ${plural(ofKind("records", now).length, "anchor")} of records and `
      + `${plural(ofKind("hour", now).length, "certificate hour")}, in ${plural(blocks, "Bitcoin block")}${sure.length === now.length ? "" : `, ${now.length - sure.length} still pending`}.`;
    $("fig-day").textContent = dayText((first + upTo) * DAY, true);
    slider.setAttribute("aria-valuetext", dayText((first + upTo) * DAY, true));
  }

  function draw() {
    const small = box.clientWidth < 560;
    const W = small ? 420 : 900, H = small ? 424 : 770, cx = W / 2, cy = H / 2;
    const S = small ? 0.545 : 1; // every radius below is for the wide figure
    const IN = 214 * S, OUT = 304 * S, BAR = 314 * S, REACH = 40 * S, NODE = 148 * S, font = small ? 12 : 14;
    // The ring is open at the left, where the hours of the day are written.
    const OPEN = 34, step = (360 - OPEN) / days;
    const turn = (d) => ((180 + OPEN / 2 + d * step) * Math.PI) / 180;
    const at = (angle, r) => [cx + r * Math.cos(angle), cy + r * Math.sin(angle)];
    const clock = (h) => ((h * 15 - 90) * Math.PI) / 180;
    const p = ([x, y]) => `${x.toFixed(1)} ${y.toFixed(1)}`;
    const arc = (r, a, b) => `M${p(at(a, r))}A${r} ${r} 0 ${b - a > Math.PI ? 1 : 0} 1 ${p(at(b, r))}`;
    const rOf = (h) => IN + 6 * S + (h / 24) * (OUT - IN - 6 * S);
    const cell = (OUT - IN - 6 * S) / 24;
    const wide = IN * ((step * Math.PI) / 180) * 0.78;
    const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, tabindex: 0, role: "img",
      "aria-label": "Every anchor by day and hour. Use the arrow keys to go from anchor to anchor. A table further down lists them all." });
    const word = (x, y, s, more = {}) => svg("text", { x: x.toFixed(1), y: y.toFixed(1), fill: MUTED, "font-size": font, ...more }, s);
    const back = svg("g", {}), threads = svg("g", { fill: "none" }), cells = svg("g", {}), names = svg("g", {}), top = svg("g", {});
    const longest = Math.max(...lights.map((a) => a.wait || 0));

    back.append(svg("circle", { cx, cy, r: OUT + REACH + 26 * S, fill: "none", stroke: "#cbd6e4", "stroke-width": 1, "stroke-dasharray": "1 7" }));
    for (let d = 0; d < days; d++) {
      const a = turn(d + 0.5), [x1, y1] = at(a, IN + 6 * S), [x2, y2] = at(a, OUT);
      back.append(svg("line", { x1, y1, x2, y2, stroke: toneOf(d), opacity: 0.17, "stroke-width": wide.toFixed(2), "stroke-dasharray": `${(cell * 0.78).toFixed(3)} ${(cell * 0.22).toFixed(3)}` }));
    }
    months.forEach((m, i) => {
      const from = turn(m.from + 0.1), to = turn(m.to + 0.9), tone = MONTHS[i % MONTHS.length];
      back.append(svg("path", { d: arc(IN, from, to), fill: "none", stroke: tone, "stroke-width": 2.2 * S }));
      const mid = (from + to) / 2, [x, y] = at(mid, OUT + REACH + 18 * S);
      if (m.to - m.from > 2) names.append(word(x, y + 5, small ? m.name.slice(0, 3) : m.name, { fill: tone, "font-weight": 620, "text-anchor": Math.cos(mid) > 0.25 ? "start" : Math.cos(mid) < -0.25 ? "end" : "middle" }));
    });
    for (const h of small ? [0, 24] : [0, 12, 24]) {
      const [x, y] = at(Math.PI, rOf(h));
      names.append(word(x, y + 4, `${String(h).padStart(2, "0")}:00`, { "text-anchor": "middle", "font-size": font - 2 }));
    }
    // The hours of the day in which blocks were made: a clock face, midnight at the top.
    const perHour = Array.from({ length: 24 }, (_, h) => lights.filter((a) => a.b !== null && Math.floor(hourOf(a.b)) === h));
    const nodes = perHour.map((list, h) => {
      const [x, y] = at(clock(h), NODE);
      return { h, x, y, list };
    });

    for (const a of [...ofKind("records"), ...ofKind("hour")]) {
      const day = turn(a.day + 0.5);
      a.angle = day;
      [a.x, a.y] = at(day, rOf(hourOf(a.t)));
      const tone = toneOf(a.day), pending = a.b === null, r = (a.kind === "hour" ? 5 : 3.7) * (small ? 0.72 : 1);
      a.marks = [];
      if (!pending) {
        a.node = nodes[Math.floor(hourOf(a.b))];
        const near = at(day, IN), pull = at(day, IN * 0.42), other = at(clock(a.node.h), NODE * 0.4);
        a.path = `M${p(near)}C${p(pull)} ${p(other)} ${p([a.node.x, a.node.y])}`;
        const t = svg("path", { d: a.path, pathLength: 1, class: "thread", stroke: a.kind === "hour" ? INK : tone, "stroke-width": small ? 0.8 : 1.25, opacity: a.kind === "hour" ? 0.6 : 0.5 });
        threads.append(t);
        a.marks.push(t);
      }
      const look = { fill: pending ? GROUND : a.kind === "hour" ? INK : tone, stroke: pending ? tone : GROUND, "stroke-width": pending ? 1.6 : 0.8, "data-light": a.kind };
      const m = a.kind === "hour" ? svg("path", { d: `M${p([a.x, a.y - r])}L${p([a.x + r, a.y])}L${p([a.x, a.y + r])}L${p([a.x - r, a.y])}Z`, ...look })
        : svg("circle", { cx: a.x.toFixed(1), cy: a.y.toFixed(1), r, ...look });
      cells.append(m);
      a.marks.push(m);
    }
    const bars = [];
    for (let d = 0; d < days; d++) {
      const most = Math.max(0, ...lights.filter((a) => a.day === d && a.wait !== null).map((a) => a.wait));
      if (!most) continue;
      const [x1, y1] = at(turn(d + 0.5), BAR), [x2, y2] = at(turn(d + 0.5), BAR + 2 + (most / longest) * REACH);
      const b = svg("line", { x1, y1, x2, y2, stroke: toneOf(d), "stroke-width": (wide * 0.62).toFixed(2) });
      bars.push([d, b]);
      cells.append(b);
    }
    for (const n of nodes) {
      if (n.list.length) cells.append(svg("circle", { cx: n.x, cy: n.y, r: (small ? 3 : 5) + Math.sqrt(n.list.length) * 0.5 * S, fill: "#fff", stroke: "#00857f", "stroke-width": 3 * (small ? 0.7 : 1) }));
      if (n.h % 6 === 0) {
        const [x, y] = at(clock(n.h), NODE - (n.h % 12 ? 34 : 24) * (small ? 0.85 : 1));
        names.append(svg("rect", { x: x - font * 1.45, y: y - font * 0.75, width: font * 2.9, height: font * 1.5, rx: 3, fill: GROUND, opacity: 0.86 }), word(x, y + font * 0.36, `${String(n.h).padStart(2, "0")}:00`, { "text-anchor": "middle", "font-weight": 560 }));
      }
    }
    root.append(back, threads, cells, names, top);

    const nearest = (e) => {
      const r = root.getBoundingClientRect(), x = ((e.clientX - r.left) * W) / r.width, y = ((e.clientY - r.top) * H) / r.height;
      const from = Math.hypot(x - cx, y - cy);
      if (from < NODE + 24 * S) {
        const n = nodes.reduce((m, q) => (Math.hypot(q.x - x, q.y - y) < Math.hypot(m.x - x, m.y - y) ? q : m));
        if (Math.hypot(n.x - x, n.y - y) < 26 && n.list.length) readHour(n.h);
        return;
      }
      if (from > OUT + REACH + 20 * S) return;
      let best = null, far = 30 ** 2;
      for (const a of lights) if (a.day <= upTo) { const d = (a.x - x) ** 2 + (a.y - y) ** 2; if (d < far) { far = d; best = a; } }
      if (best) choose(best);
    };
    root.addEventListener("pointermove", nearest);
    root.addEventListener("pointerdown", nearest);
    root.addEventListener("keydown", (e) => {
      const move = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
      if (!move) return;
      e.preventDefault();
      const seen = lights.filter((a) => a.day <= upTo), i = seen.indexOf(chosen);
      choose(seen[Math.max(0, Math.min(seen.length - 1, i < 0 ? (move > 0 ? 0 : seen.length - 1) : i + move))]);
    });
    view = { top, threads, bars, small, W, H, cx, cy, font, at, edge: OUT + REACH + 14 * S };
    box.replaceChildren(root);
    drawDays();
    reveal();
  }

  // A label on the figure: a filled box with its words, kept inside the frame.
  function chip(x, y, text, fill, side) {
    const { font, W } = view, w = text.length * font * 0.56 + 18, h = font * 1.9;
    const left = Math.max(2, Math.min(W - w - 2, side === "end" ? x - w : side === "middle" ? x - w / 2 : x));
    return svg("g", {}, svg("rect", { x: left, y: y - h / 2, width: w, height: h, rx: 4, fill }),
      svg("text", { x: left + w / 2, y: y + font * 0.35, "text-anchor": "middle", fill: "#fff", "font-size": font, "font-weight": 620 }, text));
  }
  function reveal() {
    for (const a of lights) for (const m of a.marks) m.setAttribute("visibility", a.day <= upTo ? "visible" : "hidden");
    for (const [d, b] of view.bars) b.setAttribute("visibility", d <= upTo ? "visible" : "hidden");
    for (const [d, b] of view.columns) b.setAttribute("opacity", d <= upTo ? 1 : 0.22);
    const { top, at, edge, cx, cy, small } = view;
    top.replaceChildren();
    view.threads.setAttribute("opacity", hour === null && !chosen ? 1 : 0.55);
    if (hour !== null) {
      for (const a of lights) if (a.day <= upTo && a.node && a.node.h === hour) top.append(svg("path", { d: a.path, fill: "none", stroke: BLUE, "stroke-width": small ? 1.2 : 1.8, opacity: 0.75 }));
    }
    const a = chosen && chosen.day <= upTo ? chosen : null;
    if (a) {
      const right = Math.cos(a.angle) >= 0, end = at(a.angle, edge), out = right ? 1 : -1;
      if (a.path) top.append(svg("path", { d: a.path, fill: "none", stroke: BLUE, "stroke-width": small ? 2.4 : 4 }));
      top.append(svg("path", { d: `M${a.x} ${a.y}L${end[0]} ${end[1]}h${out * 12}`, fill: "none", stroke: BLUE, "stroke-width": 1.6 }),
        svg("circle", { cx: a.x, cy: a.y, r: small ? 4.5 : 6.5, fill: BLUE, stroke: "#fff", "stroke-width": 1.6 }));
      const blockY = cy + (small && a.node ? 27 * Math.sign(a.node.y - cy || 1) : 0); // clear of the clock's own labels
      if (a.node) top.append(svg("line", { x1: a.node.x, y1: a.node.y, x2: cx, y2: blockY, stroke: BLUE, "stroke-width": 1.6 }), svg("circle", { cx: a.node.x, cy: a.node.y, r: small ? 6 : 9, fill: "#fff", stroke: BLUE, "stroke-width": small ? 3 : 5 }),
        chip(cx, blockY, `Block ${a.height.toLocaleString("en-GB")}`, BLUE, "middle"));
      top.append(chip(end[0] + out * 12, end[1], a === checked ? "Your certificate" : dayText(a.t, false), BLUE, right ? "start" : "end"));
    }
    summary();
  }
  function choose(a) {
    chosen = a;
    hour = null;
    $("fig-read").textContent = a ? (a.kind === "hour" ? `The hour that closed at ${minuteText(a.t)}, over ${plural(a.size, "issuer's hourly root", "issuers' hourly roots")}. `
      : `Anchor of ${minuteText(a.t)}, over ${plural(a.size, "hash", "hashes")} of FundingMachine's records. `) + (a.height === null ? "No Bitcoin block yet."
      : `First Bitcoin block ${a.height}, whose header says ${minuteText(a.b)}: ${waitText(a.wait)} later.`)
      : "Point at an anchor, or use the arrow keys, to read it.";
    reveal();
  }
  function readHour(h) {
    if (hour === h) return;
    hour = h;
    chosen = null;
    const now = lights.filter((a) => a.day <= upTo && a.b !== null), n = now.filter((a) => a.node.h === h).length;
    const two = (x) => `${String(x).padStart(2, "0")}:00`;
    $("fig-read").textContent = `${n} of ${plural(now.length, "anchor")} ${n === 1 ? "has its" : "have their"} first Bitcoin block between ${two(h)} and ${two(h + 1)} UTC, by the time in the block's header.`;
    reveal();
  }
  // The checked certificate's own anchor, marked in the figure when the figure holds it.
  function light(root) {
    checked = root ? lights.find((a) => a.root === root) || null : null;
    if (checked) { stop(); upTo = days - 1; slider.value = String(upTo); choose(checked); $("fig-read").textContent = `The certificate you checked rests on this anchor. ${$("fig-read").textContent}`; }
    else choose(rest);
  }

  // Under the figure: each day's anchors, and the slider that shows the ring as it stood on a day.
  function drawDays() {
    const W = Math.max(280, $("fig-days").clientWidth), H = 76, cw = W / days;
    const most = Math.max(...Array.from({ length: days }, (_, d) => ofKind("records").filter((a) => a.day === d).length));
    const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, "aria-hidden": "true" });
    view.columns = [];
    for (let d = 0; d < days; d++) {
      const mine = lights.filter((a) => a.day === d), n = ofKind("records", mine).length, k = ofKind("hour", mine).length;
      const g = svg("g", {}, svg("rect", { x: d * cw + cw * 0.11, y: 44 - (n / most) * 44, width: cw * 0.78, height: (n / most) * 44, rx: 1, fill: toneOf(d) }));
      if (k) g.append(svg("path", { d: `M${(d + 0.5) * cw} 48l3.6 3.6l-3.6 3.6l-3.6 -3.6Z`, fill: INK }));
      view.columns.push([d, g]);
      s.append(g);
    }
    const every = Math.max(1, Math.ceil(days / (W / 84)));
    for (let d = 0; d < days; d += every) if ((d + 0.5) * cw < W - 40) s.append(svg("text", { x: d * cw, y: H - 4, fill: MUTED, "font-size": 12 }, dayText((first + d) * DAY)));
    $("fig-days").replaceChildren(s);
  }
  const playIcon = (d) => $("play").replaceChildren(svg("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" }, svg("path", { d })));
  function stop() { clearInterval(timer); timer = null; playIcon(PLAY); $("play").setAttribute("aria-label", "Play the days"); }
  $("play").addEventListener("click", () => {
    if (timer) { stop(); return; }
    if (upTo >= days - 1) upTo = -1;
    playIcon(PAUSE);
    $("play").setAttribute("aria-label", "Pause");
    choose(null);
    timer = setInterval(() => { upTo += 1; slider.value = String(upTo); reveal(); if (upTo >= days - 1) { stop(); choose(checked || rest); } }, 110);
  });
  slider.addEventListener("input", () => { stop(); upTo = Number(slider.value); reveal(); });
  if (still) $("play").hidden = true;
  stop();

  const key = (mark, label) => el("span", {}, svg("svg", { viewBox: "3 0 16 12", "aria-hidden": "true" }, mark), el("span", { text: label }));
  const dot = (attrs) => svg("circle", { cx: 11, cy: 6, r: 4, ...attrs });
  $("legend").append(key(dot({ fill: MONTHS[1] }), "Anchor of records"), key(svg("path", { d: "M11 1L16 6L11 11L6 6Z", fill: INK }), "Hour certificates rest on"),
    ...(lights.some((a) => a.b === null) ? [key(dot({ r: 3.4, fill: GROUND, stroke: MONTHS[1], "stroke-width": 1.6 }), "No Bitcoin block yet")] : []),
    key(dot({ r: 3.4, fill: "#fff", stroke: MONTHS[1], "stroke-width": 2.6 }), "Hour its block was made, UTC"),
    key(svg("rect", { x: 9, y: 1, width: 4, height: 10, fill: MONTHS[1] }), "Longest wait that day"), el("a", { href: $("fig-note") ? "#fig-note" : "./#fig-note", text: "How to read" }));

  if ($("fig-note")) note();
  function note() {
    const records = ofKind("records"), hours = ofKind("hour");
    const waits = records.filter((a) => a.wait !== null).map((a) => a.wait).sort((a, b) => a - b);
    const half = waits.length % 2 ? waits[(waits.length - 1) / 2] : (waits[waits.length / 2 - 1] + waits[waits.length / 2]) / 2;
    const blocksOf = new Set(lights.filter((a) => a.height !== null).map((a) => a.height)).size;
    const span = (list) => `from ${dayText(list[0].t, true)} to ${dayText(list[list.length - 1].t, true)}`;
    const filed = Date.parse(record.verdict.replace(/T(\d\d)(\d\d)Z$/, "T$1:$2:00Z"));
    $("fig-note").append(
      el("p", { text: "An anchor puts one hash, standing for many, where nobody can move it in time. Each spoke of the ring is a day, and each place along it an hour of that day, midnight on the inside. "
        + "A thread runs from an anchor to the hour of the day, on the clock in the middle, in which its first Bitcoin block was made. The bars outside give each day's longest wait for a block." }),
      el("p", { text: `${plural(records.length, "anchor")} of records: every anchor in the Ledger's public mirror, ${span(records)}. Each is one root over the hashes of `
        + "FundingMachine's own published records: its rulings, its decisions and its release manifests. None of them is a certificate, a document or a customer."
        + (records.length > waits.length ? ` ${records.length - waits.length} of them had no Bitcoin block yet, and are drawn hollow.` : "") }),
      ...(hours.length ? [el("p", { text: `${plural(hours.length, "certificate hour")}: every anchored hour in the Ledger's public listing, ${span(hours)}. Each is one root over the hourly roots `
        + "that issuers signed. A certificate rests on one of these. The number counts hours, and one hour can hold any number of certificates, or none." })] : []),
      el("p", { text: `${plural(blocksOf, "Bitcoin block")}: one block can confirm several anchors. An anchor can be in several blocks, and only the first is counted and drawn.` }),
      el("p", { text: `The wait: half of the anchors of records waited under ${waitText(half)}, and the longest ${waitText(waits[waits.length - 1])}. For a certificate hour the wait starts when `
        + "the hour closed. A block's time is the one its miner wrote in its header, which can be off by up to about two hours, so a wait is a guide and not a measurement." }),
      el("p", {}, el("span", { text: "Where it comes from: " }),
        el("a", { href: `https://github.com/Korentsvit/fundingmachine-verify/tree/main/verdicts/ledger-anchors/${record.verdict}`, text: `the verdict filed on ${dayText(filed, true)}` }),
        el("span", { text: `, on the mirror at ${record.commit.slice(0, 12)}. That verdict checked every anchor of records. The certificate hours are as the Ledger lists them: checking a certificate above is what checks its hour. ` }),
        el("a", { href: "anchors.html", text: "Check every anchor of records yourself" }), el("span", { text: "." })));
    $("fig-table").addEventListener("toggle", () => {
      const list = $("fig-table").querySelector(".scroll");
      if (list.firstChild) return;
      const cellsOf = (tag, values) => el("tr", {}, ...values.map((v) => el(tag, { text: v })));
      list.append(el("table", { class: "table" }, el("thead", {}, cellsOf("th", ["Kind", "Made, or hour closed", "Hashes under it", "First Bitcoin block", "Block's own time", "Wait"])),
        el("tbody", {}, ...lights.map((a) => cellsOf("td", [a.kind === "hour" ? "certificate hour" : "records", minuteText(a.t), String(a.size), a.height === null ? "pending" : String(a.height), a.b === null ? "" : minuteText(a.b), waitText(a.wait)])))));
    });
  }

  // At rest the figure shows one certificate hour, the first, so that a reader sees what an anchor is made of.
  const rest = lights.find((a) => a.kind === "hour" && a.b !== null) || null;
  // A link to one light, /?at=2026-10-17T18:00:00.000Z#timeline: the time an anchor was made, or an hour's start.
  const linked = lights.find((a) => a.at === new URLSearchParams(location.search).get("at"));
  if (!still && !linked) { figure.classList.add("first"); setTimeout(() => figure.classList.remove("first"), 1700); }
  draw();
  choose(linked || rest);
  if (linked) figure.scrollIntoView();
  let seenWidth = box.clientWidth;
  new ResizeObserver(() => { const w = box.clientWidth; if (w !== seenWidth) { seenWidth = w; draw(); } }).observe(box);
  return light;
}
