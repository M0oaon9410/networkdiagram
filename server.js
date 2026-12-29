// AON (Asset and Operational Network, formerly NetPlan) server: serves the diagram editor and stores diagrams as JSON files.
// No external dependencies, Node.js 24+ (the audit log uses the built-in node:sqlite).
"use strict";
const http = require("http");
const fs = require("fs");
const fsp = fs.promises;
const path = require("path");
const crypto = require("crypto");
const { createAuth, resetMfaCli } = require("./lib/auth");
if (process.argv[2] === "reset-mfa") {
  const dir = require("path").resolve(process.env.DATA_DIR || require("path").join(__dirname, "data"));
  const ok = resetMfaCli(dir, process.argv[3]);
  console.log(ok ? `MFA turned off for ${process.argv[3]}. Restart the server (docker compose restart) so it takes effect.` : `No account with e-mail ${process.argv[3]}`);
  process.exit(ok ? 0 : 1);
}
const { createAudit } = require("./lib/audit");
const { createLive, CLIENT_RE, SEL_RE } = require("./lib/live");

const PORT = parseInt(process.env.PORT || "8080", 10);
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, "data"));
const PUBLIC_DIR = path.join(__dirname, "public");
const MAX_BODY = 5 * 1024 * 1024;
const ID_RE = /^[a-z0-9-]{1,64}$/;
const FONT_RE = /^[a-z0-9-]+\.(woff2|txt)$/;
// Login is on unless AUTH=off (then anyone who can reach the port may edit, as before).
const AUTH_ON = !/^(0|off|false|no)$/i.test(process.env.AUTH || "");
const CAN_EDIT = ["admin", "editor"];
const CAN_VIEW = ["admin", "editor", "viewer"];
// app.html holds the page content only; wrap it in a document skeleton once at startup.
const APP_HTML =
  '<!doctype html><html lang="th"><head><meta charset="utf-8">' +
  '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">' +
  "<style>:root{padding-top:env(safe-area-inset-top,0px);padding-bottom:env(safe-area-inset-bottom,0px)}" +
  "body{margin:0;font-size:14px}img{max-width:100%}[hidden]{display:none!important}</style></head><body>" +
  fs.readFileSync(path.join(PUBLIC_DIR, "app.html"), "utf8") +
  "</body></html>";

// Only the page's own script may run: CSP names it by its SHA-256 hash instead of allowing any inline script,
// so markup that somehow got injected into the page still could not run code.
const SCRIPT_HASHES = [...APP_HTML.matchAll(/<script>([\s\S]*?)<\/script>/g)]
  .map((m) => `'sha256-${crypto.createHash("sha256").update(m[1], "utf8").digest("base64")}'`);

// Everything the page needs is served from here; no framing by other sites; tokens in URLs never leak via Referer.
const SECURITY_HEADERS = {
  // HSTS: browsers that reached us over HTTPS stay on HTTPS for a year, this host and any name below it (ignored on plain HTTP, per RFC 6797)
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  // style-src keeps 'unsafe-inline': the page sets positions and colours through style attributes, which hashes cannot cover
  "Content-Security-Policy": `default-src 'self'; script-src 'self' ${SCRIPT_HASHES.join(" ")}; script-src-attr 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`,
};

fs.mkdirSync(DATA_DIR, { recursive: true });
const audit = createAudit({ dataDir: DATA_DIR });
const auth = AUTH_ON ? createAuth({ dataDir: DATA_DIR, audit }) : null;
const live = createLive();

function send(res, status, body, type = "application/json; charset=utf-8") {
  if (status === 204) { res.writeHead(204, { "Cache-Control": "no-store", ...SECURITY_HEADERS }); return res.end(); }
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(typeof body === "string" ? body : JSON.stringify(body));
  res.writeHead(status, { "Content-Type": type, "Content-Length": buf.length, "Cache-Control": "no-store", ...SECURITY_HEADERS });
  res.end(buf);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(Object.assign(new Error("too large"), { status: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function validDiagram(d) {
  return d && typeof d === "object" && Array.isArray(d.nodes) && Array.isArray(d.links || []) && Array.isArray(d.zones || []);
}

const fileFor = (id) => path.join(DATA_DIR, id + ".json");
// Every write bumps `rev`; files from before revisions count as rev 0.
const revOf = (d) => (d && Number.isInteger(d.rev) && d.rev > 0 ? d.rev : 0);

async function readDiagram(id) {
  try { return JSON.parse(await fsp.readFile(fileFor(id), "utf8")); } catch (e) { return null; }
}
async function writeDiagram(id, d, me, rev) {
  const rec = { ...d, rev, updatedAt: new Date().toISOString(), updatedBy: me ? me.name : undefined };
  const tmp = fileFor(id) + "." + process.pid + ".tmp";
  await fsp.writeFile(tmp, JSON.stringify(rec, null, 2));
  await fsp.rename(tmp, fileFor(id));
  return rec;
}
// Writes to one diagram run one at a time, so the revision check and the write cannot interleave.
const writeQueues = new Map();
function serialize(id, fn) {
  const run = (writeQueues.get(id) || Promise.resolve()).then(fn);
  const tail = run.catch(() => {});
  writeQueues.set(id, tail);
  tail.then(() => { if (writeQueues.get(id) === tail) writeQueues.delete(id); });
  return run;
}
const liveUser = (me) => (me ? { id: me.id, name: me.name } : { id: "", name: "" });
const clientOf = (req) => { const c = String(req.headers["x-netplan-client"] || ""); return CLIENT_RE.test(c) ? c : ""; };

async function listDiagrams() {
  const files = (await fsp.readdir(DATA_DIR)).filter((f) => f.endsWith(".json"));
  const out = [];
  for (const f of files) {
    try {
      const d = JSON.parse(await fsp.readFile(path.join(DATA_DIR, f), "utf8"));
      out.push({ id: f.slice(0, -5), title: d.title || "(ไม่มีชื่อ)", area: typeof d.area === "string" ? d.area.slice(0, 80) : "", nodes: (d.nodes || []).length, updatedAt: d.updatedAt || null, updatedBy: d.updatedBy || null });
    } catch (e) { /* skip unreadable file */ }
  }
  return out.sort((a, b) => String(b.updatedAt).localeCompare(String(a.updatedAt)));
}

const readJson = async (req) => { const t = await readBody(req); return t ? JSON.parse(t) : {}; };

async function api(req, res, parts) {
  // parts: ["api", "diagrams", id?] and the account routes below
  if (parts[1] === "health" && req.method === "GET") return send(res, 200, { app: "netplan", ok: true, auth: AUTH_ON });
  // Writes must carry a header that a cross-site form or image cannot add.
  if (req.method !== "GET" && req.headers["x-netplan"] !== "1") return send(res, 403, { error: "missing X-NetPlan header" });
  let me = null;
  if (AUTH_ON) {
    const reply = ([status, body]) => send(res, status, body);
    if (parts[1] === "auth" && parts.length === 3 && req.method === "POST") {
      const b = await readJson(req);
      switch (parts[2]) {
        case "register": return reply(await auth.register(req, b));
        case "login": return reply(await auth.login(req, res, b));
        case "mfa": return reply(await auth.loginMfa(req, res, b));
        case "logout": return reply(auth.logout(req, res));
        case "resend": return reply(await auth.resend(req, b));
        case "forgot": return reply(await auth.forgot(req, b));
        case "reset": return reply(await auth.reset(req, b));
      }
      return send(res, 404, { error: "not found" });
    }
    if (parts[1] === "auth" && parts[2] === "session" && parts.length === 3 && req.method === "GET") return send(res, 200, { active: auth.sessionActive(req) });
    me = auth.currentUser(req, res);
    if (!me) return send(res, 401, auth.hasUsers() ? { error: "login_required" } : { error: "login_required", hasUsers: false });
    if (parts[1] === "me") {
      if (parts.length === 2 && req.method === "GET") return send(res, 200, auth.publicUser(me));
      if (parts[2] === "password" && req.method === "POST") return reply(await auth.changePassword(req, me, await readJson(req)));
      if (parts[2] === "mfa" && parts.length === 4 && req.method === "POST") {
        const b = await readJson(req);
        switch (parts[3]) {
          case "setup": return reply(await auth.mfaSetup(req, me));
          case "enable": return reply(await auth.mfaEnable(req, me, b));
          case "recovery": return reply(await auth.mfaRecovery(req, me, b));
          case "disable": return reply(await auth.mfaDisable(req, me, b));
        }
      }
      return send(res, 404, { error: "not found" });
    }
    // a role that must use MFA can do nothing else until the authenticator app is set up
    if (auth.mfaSetupNeeded(me)) return send(res, 403, { error: "mfa_setup_required" });
    if (parts[1] === "audit" && parts.length === 2 && req.method === "GET") {
      if (me.role !== "admin") return send(res, 403, { error: "admin_only" });
      const q = new URL(req.url, "http://x").searchParams;
      return send(res, 200, await audit.query(Object.fromEntries(q)));
    }
    if (parts[1] === "users" || parts[1] === "settings") {
      if (me.role !== "admin") return send(res, 403, { error: "admin_only" });
      if (parts[1] === "users" && parts.length === 2 && req.method === "GET") return reply(auth.listUsers());
      if (parts[1] === "users" && parts.length === 2 && req.method === "POST") return reply(await auth.createUser(req, me, await readJson(req)));
      if (parts[1] === "users" && parts.length === 3 && ID_RE.test(parts[2])) {
        if (req.method === "PATCH") return reply(await auth.updateUser(req, me, parts[2], await readJson(req)));
        if (req.method === "DELETE") return reply(await auth.deleteUser(req, me, parts[2]));
      }
      if (parts[1] === "settings" && parts.length === 2 && req.method === "GET") return reply(auth.getSettings(req));
      if (parts[1] === "settings" && parts.length === 2 && req.method === "PUT") return reply(await auth.putSettings(req, me, await readJson(req)));
      if (parts[1] === "settings" && parts[2] === "test" && req.method === "POST") return reply(await auth.testMail(req, me));
      return send(res, 404, { error: "not found" });
    }
    if (!CAN_VIEW.includes(me.role)) return send(res, 403, { error: "pending" });
    // viewers still share what they are looking at; every other write needs an editor
    const presence = parts[1] === "diagrams" && parts[3] === "presence" && req.method === "POST";
    if (req.method !== "GET" && !presence && !CAN_EDIT.includes(me.role)) return send(res, 403, { error: "read_only" });
  }
  if (parts[1] !== "diagrams" || parts.length > 4) return send(res, 404, { error: "not found" });
  const id = parts[2];

  if (!id) {
    if (req.method === "GET") return send(res, 200, await listDiagrams());
    if (req.method === "POST") {
      const d = JSON.parse(await readBody(req));
      if (!validDiagram(d)) return send(res, 400, { error: "invalid diagram" });
      const newId = crypto.randomBytes(6).toString("hex");
      const rec = await writeDiagram(newId, d, me, 1);
      audit.diagramCreated(req, me, newId, d);
      return send(res, 201, { id: newId, rev: rec.rev });
    }
    return send(res, 405, { error: "method not allowed" });
  }

  if (!ID_RE.test(id)) return send(res, 400, { error: "invalid id" });
  if (parts.length === 4) return diagramLive(req, res, id, parts[3], me);
  if (req.method === "GET") {
    try { return send(res, 200, await fsp.readFile(fileFor(id))); }
    catch (e) { return send(res, 404, { error: "not found" }); }
  }
  if (req.method === "PUT") {
    const d = JSON.parse(await readBody(req));
    if (!validDiagram(d)) return send(res, 400, { error: "invalid diagram" });
    // X-NetPlan-Rev names the revision the edit started from; without it the save overwrites whatever is there
    const revHeader = req.headers["x-netplan-rev"];
    const base = revHeader === undefined ? null : /^\d{1,12}$/.test(String(revHeader)) ? +revHeader : NaN;
    if (Number.isNaN(base)) return send(res, 400, { error: "invalid rev" });
    return serialize(id, async () => {
      const before = await readDiagram(id);
      if (base !== null && base > 0 && !before) return send(res, 410, { error: "deleted" });
      const cur = revOf(before);
      if (base !== null && before && base !== cur) {
        return send(res, 409, { error: "conflict", rev: cur, updatedAt: before.updatedAt || null, updatedBy: before.updatedBy || null, diagram: before });
      }
      const rec = await writeDiagram(id, d, me, cur + 1);
      if (before) audit.diagramSaved(req, me, id, before, d); else audit.diagramCreated(req, me, id, d);
      live.saved(id, rec.rev, liveUser(me), clientOf(req));
      return send(res, 200, { id, rev: rec.rev, updatedAt: rec.updatedAt });
    });
  }
  if (req.method === "DELETE") {
    return serialize(id, async () => {
      const before = await readDiagram(id);
      await fsp.rm(fileFor(id), { force: true });
      if (before) audit.diagramDeleted(req, me, id, before);
      live.deleted(id, liveUser(me), clientOf(req));
      return send(res, 204, "");
    });
  }
  return send(res, 405, { error: "method not allowed" });
}

// GET /api/diagrams/:id/events?client=… is the live stream; POST …/presence { client, sel } shares a selection.
async function diagramLive(req, res, id, what, me) {
  if (what === "events" && req.method === "GET") {
    const client = new URL(req.url, "http://x").searchParams.get("client") || "";
    if (!CLIENT_RE.test(client)) return send(res, 400, { error: "invalid client" });
    const d = await readDiagram(id);
    if (!d) return send(res, 404, { error: "not found" });
    // X-Accel-Buffering stops nginx from holding events back
    res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store", "X-Accel-Buffering": "no", ...SECURITY_HEADERS });
    live.join(id, client, liveUser(me), res, revOf(d));
    return;
  }
  if (what === "presence" && req.method === "POST") {
    const b = JSON.parse((await readBody(req)) || "{}");
    const client = String(b.client || ""), sel = String(b.sel || "");
    if (!CLIENT_RE.test(client) || !SEL_RE.test(sel)) return send(res, 400, { error: "invalid presence" });
    return live.select(id, client, liveUser(me).id, sel) ? send(res, 204, "") : send(res, 404, { error: "not connected" });
  }
  return send(res, 404, { error: "not found" });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://localhost");
    let parts;
    try { parts = url.pathname.split("/").filter(Boolean).map(decodeURIComponent); }
    catch (e) { return send(res, 400, { error: "bad_request" }); }
    if (parts[0] === "api") return await api(req, res, parts);
    if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) return send(res, 200, APP_HTML, "text/html; charset=utf-8");
    if (req.method === "GET" && url.pathname === "/verify" && AUTH_ON) {
      const ok = await auth.verify(url.searchParams.get("token") || "", req);
      res.writeHead(302, { Location: "/?verified=" + (ok ? "1" : "0"), "Cache-Control": "no-store", ...SECURITY_HEADERS });
      return res.end();
    }
    if (req.method === "GET" && parts[0] === "fonts" && parts.length === 2 && FONT_RE.test(parts[1])) {
      try {
        const buf = await fsp.readFile(path.join(PUBLIC_DIR, "fonts", parts[1]));
        res.writeHead(200, { "Content-Type": parts[1].endsWith(".woff2") ? "font/woff2" : "text/plain; charset=utf-8", "Content-Length": buf.length, "Cache-Control": "public, max-age=604800", ...SECURITY_HEADERS });
        return res.end(buf);
      } catch (e) { return send(res, 404, "Not found", "text/plain; charset=utf-8"); }
    }
    return send(res, 404, "Not found", "text/plain; charset=utf-8");
  } catch (e) {
    const status = e.status || (e instanceof SyntaxError ? 400 : 500);
    if (status === 500) console.error(e);
    if (!res.headersSent) send(res, status, { error: status === 400 ? "invalid JSON" : e.message });
  }
});

server.listen(PORT, () => console.log(`AON running on http://localhost:${PORT} (data: ${DATA_DIR}, login ${AUTH_ON ? "on" : "off"})`));
// write any gathered diagram edits to the audit log before stopping
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => { live.closeAll(); audit.flushAll().finally(() => server.close(() => { audit.close(); process.exit(0); })); setTimeout(() => process.exit(0), 3000).unref(); });
