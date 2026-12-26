// What check.mjs and certificate.mjs share: the built site served with the Content Security Policy its build wrote, and
// the two block explorers answered from a headers file.
import { createServer } from "node:http";
import { existsSync, readFileSync } from "node:fs";
import { extname, join } from "node:path";

const types = { ".html": "text/html", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".mjs": "text/javascript", ".js": "text/javascript", ".wasm": "application/wasm",
  ".json": "application/json", ".txt": "text/plain", ".zip": "application/zip", ".whl": "application/zip", ".pem": "text/plain",
  ".pdf": "application/pdf" };
export const cors = { "Access-Control-Allow-Origin": "*" };

export async function serve(site) {
  const policy = readFileSync(join(site, "csp.txt"), "utf8").trim();
  const server = createServer((req, res) => {
    const name = decodeURIComponent(new URL(req.url, "http://x").pathname.slice(1)) || "index.html";
    if (name.includes("/") || name.startsWith(".") || !existsSync(join(site, name))) { res.writeHead(404).end(); return; }
    res.writeHead(200, { "Content-Type": types[extname(name)] || "application/octet-stream", "Content-Security-Policy": policy,
      "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer" }).end(readFileSync(join(site, name)));
  });
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  return { server, origin: `http://127.0.0.1:${server.address().port}` };
}

// The headers files this repository commits: "# HEIGHT: block HASH", then "HEIGHT HEX".
export function headersOf(...files) {
  const heights = new Map();
  for (const file of files) for (const line of readFileSync(file, "utf8").split("\n")) {
    const c = line.match(/^# (\d+): block ([0-9a-f]{64})/);
    const h = line.match(/^(\d+) ([0-9a-f]{160})$/);
    if (c) heights.set(c[1], { hash: c[2] });
    if (h) heights.get(h[1]).header = h[2];
  }
  return heights;
}

// `alter.headerHost` answers `alter.headerHeight` with another real header, with its proof of work, in place of the
// right one: a disagreement between the two explorers, not a bad header.
// Each host in `alter.down` answers 503 to everything.
export function answerExplorers(page, heights, asked, alter = {}) {
  return page.route(/^https:\/\/(mempool\.space|blockstream\.info)\/api\//, (route) => {
    const u = new URL(route.request().url());
    asked.add(u.host);
    if ((alter.down || []).includes(u.host)) return route.fulfill({ status: 503, headers: cors, body: "" });
    let m = u.pathname.match(/^\/api\/block-height\/(\d+)$/);
    if (m && heights.has(m[1])) return route.fulfill({ status: 200, headers: cors, body: heights.get(m[1]).hash });
    m = u.pathname.match(/^\/api\/block\/([0-9a-f]{64})\/header$/);
    const entry = m && [...heights.entries()].find(([, v]) => v.hash === m[1]);
    if (!entry) return route.fulfill({ status: 404, headers: cors, body: "Block not found" });
    let header = entry[1].header;
    if (alter.headerHost === u.host && alter.headerHeight === entry[0]) header = [...heights.values()].find((v) => v.hash !== m[1]).header;
    return route.fulfill({ status: 200, headers: cors, body: header });
  });
}
