// Accounts, sessions, roles and e-mail verification for AON (formerly NetPlan).
// Everything lives in DATA_DIR/auth/*.json; tokens are stored only as SHA-256 hashes.
"use strict";
const fs = require("fs");
const fsp = fs.promises;
const path = require("path");
const crypto = require("crypto");
const { sendMail } = require("./mailer");
const totp = require("./totp");

// "pending" can sign in but sees nothing until an admin grants a real role.
const ROLES = ["admin", "editor", "viewer", "pending"];
const VERIFY_HOURS = 48;
const RESET_HOURS = 1;
const COOKIE = "np_sid";
const MFA_TICKET_MIN = 5;        // after the password, the 6-digit code must follow within 5 minutes
const MFA_SETUP_MIN = 15;
const MFA_ROLES = ["admin", "editor", "viewer"];
const EMAIL_RE = /^[^\s@<>"']+@[^\s@<>"']+\.[^\s@<>"']+$/;
// Absolute lifetime and idle timeout (override with SESSION_DAYS / SESSION_IDLE_MIN, or SESSION_IDLE_MS in tests).
function sessionLimits(env) {
  const days = Math.max(1, Math.min(365, +(env.SESSION_DAYS || 30) || 30));
  const idleMs = env.SESSION_IDLE_MS
    ? Math.max(100, +env.SESSION_IDLE_MS || 100)
    : Math.max(60e3, (+(env.SESSION_IDLE_MIN || 30) || 30) * 60e3);
  return { days, idleMs, idleSec: Math.max(1, Math.round(idleMs / 1000)) };
}

const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");
const token = () => crypto.randomBytes(32).toString("hex");
const now = () => Date.now();

function scrypt(password, salt) {
  return new Promise((resolve, reject) => crypto.scrypt(password, salt, 64, { N: 16384, r: 8, p: 1 }, (e, k) => (e ? reject(e) : resolve(k))));
}

class JsonStore {
  constructor(file, init) {
    this.file = file;
    try { this.data = JSON.parse(fs.readFileSync(file, "utf8")); } catch (e) { this.data = init; }
    this.queue = Promise.resolve();
  }
  save() {
    const snapshot = JSON.stringify(this.data, null, 2);
    this.queue = this.queue.then(async () => {
      const tmp = this.file + "." + process.pid + ".tmp";
      await fsp.writeFile(tmp, snapshot, { mode: 0o600 });
      await fsp.rename(tmp, this.file);
    }).catch((e) => console.error("auth store write failed:", e.message));
    return this.queue;
  }
}

function createAuth({ dataDir, env = process.env, audit = { log() {} } }) {
  const dir = path.join(dataDir, "auth");
  fs.mkdirSync(dir, { recursive: true });
  const users = new JsonStore(path.join(dir, "users.json"), { users: [] });
  const sessions = new JsonStore(path.join(dir, "sessions.json"), {});
  const settings = new JsonStore(path.join(dir, "settings.json"), {});

  // SMTP from the admin's settings page, falling back to environment variables.
  function smtp() {
    const s = settings.data.smtp || {};
    return {
      host: s.host || env.SMTP_HOST || "",
      port: +(s.port || env.SMTP_PORT || 0) || undefined,
      secure: s.host ? !!s.secure : /^(1|true|yes)$/i.test(env.SMTP_SECURE || ""),
      user: s.host ? s.user || "" : env.SMTP_USER || "",
      pass: s.host ? s.pass || "" : env.SMTP_PASS || "",
      from: (s.host ? s.from : env.SMTP_FROM) || "",
    };
  }
  const mailReady = () => !!smtp().host;
  const appUrl = (req) => (settings.data.appUrl || env.APP_URL || originOf(req)).replace(/\/+$/, "");

  function originOf(req) {
    const proto = (req.headers["x-forwarded-proto"] || "").split(",")[0].trim() || (req.socket.encrypted ? "https" : "http");
    return `${proto}://${req.headers.host || "localhost"}`;
  }

  const findByEmail = (email) => users.data.users.find((u) => u.email === email);
  const findById = (id) => users.data.users.find((u) => u.id === id);
  // Roles that must use an authenticator app: the admin's choice on the settings page, else MFA_REQUIRED (default: admin).
  function mfaRoles() {
    const v = Array.isArray(settings.data.mfaRoles) ? settings.data.mfaRoles : String(env.MFA_REQUIRED ?? "admin").split(",");
    return v.map((r) => String(r).trim()).filter((r) => MFA_ROLES.includes(r));
  }
  const mfaOn = (u) => !!(u && u.mfa && u.mfa.secret);
  const mfaSetupNeeded = (u) => !!u && mfaRoles().includes(u.role) && !mfaOn(u);
  const publicUser = (u) => ({ id: u.id, email: u.email, name: u.name, role: u.role, verified: !!u.verified, createdAt: u.createdAt, lastLogin: u.lastLogin || null, mfa: mfaOn(u), mfaRequired: mfaRoles().includes(u.role), mfaSetupRequired: mfaSetupNeeded(u) });
  const admins = () => users.data.users.filter((u) => u.role === "admin" && u.verified);

  // ---- e-mail ----
  const mailShell = (title, body, link, cta) => ({
    html: `<div style="font-family:Tahoma,Arial,sans-serif;max-width:520px;margin:auto;color:#1c2430"><h2 style="font-size:18px">${title}</h2><p style="line-height:1.6">${body}</p><p><a href="${link}" style="display:inline-block;background:#2652c4;color:#fff;padding:10px 18px;border-radius:8px;text-decoration:none">${cta}</a></p><p style="color:#6b7684;font-size:12px;line-height:1.6">หากกดปุ่มไม่ได้ ให้คัดลอกลิงก์นี้ไปเปิดในเบราว์เซอร์ / If the button does not work, open this link:<br>${link}</p></div>`,
    text: `${title}\n\n${body.replace(/<br>/g, "\n")}\n\n${link}\n`,
  });
  // Every send is written to the activity log (group "mail") and the latest result is shown on the settings page,
  // so an admin can see why a user got no e-mail without reading the server log.
  let lastMail = null;
  async function deliver(to, subject, parts, linkForLog, req, kind) {
    if (!mailReady()) {
      console.log(`[netplan] SMTP not configured. ${subject} for ${to}: ${linkForLog}`);
      lastMail = { at: new Date().toISOString(), ok: false, to, kind, error: "SMTP not configured" };
      audit.log(req, null, "mail.not_configured", { to, kind });
      return false;
    }
    try {
      await sendMail(smtp(), { to, subject, ...parts });
      lastMail = { at: new Date().toISOString(), ok: true, to, kind };
      audit.log(req, null, "mail.sent", { to, kind });
      return true;
    } catch (e) {
      console.error(`[netplan] mail to ${to} failed: ${e.message}. Link: ${linkForLog}`);
      lastMail = { at: new Date().toISOString(), ok: false, to, kind, error: String(e.message).slice(0, 300) };
      audit.log(req, null, "mail.failed", { to, kind, error: lastMail.error });
      return false;
    }
  }
  function sendVerify(req, u) {
    const t = token();
    u.verifyHash = sha(t); u.verifyExp = now() + VERIFY_HOURS * 3600e3;
    const link = `${appUrl(req)}/verify?token=${t}`;
    return deliver(u.email, "ยืนยันอีเมลสำหรับ AON / Verify your AON e-mail",
      mailShell("ยืนยันอีเมลของคุณ / Verify your e-mail", `สวัสดีคุณ ${escapeHtml(u.name)}<br>กดปุ่มด้านล่างเพื่อยืนยันอีเมลและเปิดใช้บัญชี AON ลิงก์ใช้ได้ ${VERIFY_HOURS} ชั่วโมง<br>Click the button to verify your e-mail and activate your account.`, link, "ยืนยันอีเมล / Verify"), link, req, "verify");
  }
  function sendReset(req, u) {
    const t = token();
    u.resetHash = sha(t); u.resetExp = now() + RESET_HOURS * 3600e3;
    const link = `${appUrl(req)}/?reset=${t}`;
    return deliver(u.email, "ตั้งรหัสผ่านใหม่ AON / Reset your AON password",
      mailShell("ตั้งรหัสผ่านใหม่ / Reset password", `มีการขอตั้งรหัสผ่านใหม่สำหรับบัญชี ${escapeHtml(u.email)} ลิงก์ใช้ได้ ${RESET_HOURS} ชั่วโมง ถ้าคุณไม่ได้ขอ ไม่ต้องทำอะไร<br>Someone asked to reset this account's password. Ignore this if it was not you.`, link, "ตั้งรหัสผ่านใหม่ / Reset password"), link, req, "reset");
  }

  // ---- sessions ----
  // Absolute cap (SESSION_DAYS, default 30) and idle timeout (SESSION_IDLE_MIN, default 30 minutes).
  // Each authenticated request refreshes "last"; after idle with no requests the cookie is refused.
  const { days: SESSION_DAYS, idleMs: SESSION_IDLE_MS, idleSec: SESSION_IDLE_SEC } = sessionLimits(env);
  const lastSaved = new Map();

  function parseCookies(req) {
    const out = {};
    for (const part of (req.headers.cookie || "").split(";")) {
      const i = part.indexOf("="); if (i < 0) continue;
      try { out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); } catch (e) { /* malformed cookie: ignore */ }
    }
    return out;
  }
  function sessionDead(s, t0 = now()) {
    if (!s) return true;
    if (s.exp < t0) return true;
    // Sessions from before idle tracking have no "last"; treat the first check as activity.
    if (s.last != null && s.last + SESSION_IDLE_MS < t0) return true;
    return false;
  }
  function pruneSessions() {
    const t0 = now();
    let changed = false;
    for (const [k, s] of Object.entries(sessions.data)) {
      if (sessionDead(s, t0)) { delete sessions.data[k]; lastSaved.delete(k); changed = true; }
    }
    if (changed) sessions.save();
  }
  function touchSession(key, s, req, res, tokenValue) {
    const t0 = now();
    s.last = t0;
    const remainAbs = Math.max(0, Math.floor((s.exp - t0) / 1000));
    const maxAge = Math.min(SESSION_IDLE_SEC, remainAbs);
    if (res && !res.headersSent && maxAge > 0 && tokenValue) {
      res.setHeader("Set-Cookie", cookieHeader(req, tokenValue, maxAge));
    }
    // Presence and other frequent calls should not rewrite the file every time.
    const prev = lastSaved.get(key) || 0;
    if (t0 - prev >= Math.min(60e3, SESSION_IDLE_MS / 2)) {
      lastSaved.set(key, t0);
      sessions.save();
    }
  }
  function currentUser(req, res) {
    const t = parseCookies(req)[COOKIE];
    if (!t) return null;
    const key = sha(t);
    const s = sessions.data[key];
    if (sessionDead(s)) {
      if (s) { delete sessions.data[key]; lastSaved.delete(key); sessions.save(); }
      return null;
    }
    if (s.last == null) s.last = now();
    const u = findById(s.uid);
    if (!(u && u.verified)) return null;
    touchSession(key, s, req, res, t);
    return u;
  }
  // Is this browser still signed in? Looking does not count as activity, so an open tab can keep asking.
  function sessionActive(req) {
    const t = parseCookies(req)[COOKIE], s = t && sessions.data[sha(t)];
    const u = s && !sessionDead(s) && findById(s.uid);
    return !!(u && u.verified);
  }
  function cookieHeader(req, value, maxAge) {
    const secure = originOf(req).startsWith("https") ? "; Secure" : "";
    return `${COOKIE}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`;
  }
  function startSession(req, res, u) {
    const t = token();
    const t0 = now();
    pruneSessions();
    sessions.data[sha(t)] = { uid: u.id, exp: t0 + SESSION_DAYS * 864e5, last: t0 };
    lastSaved.set(sha(t), t0);
    sessions.save();
    const maxAge = Math.min(SESSION_IDLE_SEC, SESSION_DAYS * 86400);
    res.setHeader("Set-Cookie", cookieHeader(req, t, maxAge));
  }
  function dropSessions(uid, keepReq) {
    const keep = keepReq && parseCookies(keepReq)[COOKIE];
    for (const [k, s] of Object.entries(sessions.data)) if (s.uid === uid && (!keep || k !== sha(keep))) { delete sessions.data[k]; lastSaved.delete(k); }
    sessions.save();
  }

  // ---- brute-force guard: 10 failures per IP+email in 15 minutes ----
  const fails = new Map();
  // Behind Cloudflare every request comes from a Cloudflare address, so use the visitor's address it passes on.
  // That header can be forged by anyone reaching the port directly, so each account also has its own cap.
  const clientIp = (req) => String(req.headers["cf-connecting-ip"] || "").trim() || req.socket.remoteAddress || "";
  const failKey = (req, email) => clientIp(req) + "|" + email;
  function tooMany(req, email) {
    const f = fails.get(failKey(req, email)), g = fails.get("*|" + email);
    return (f && f.n >= 10 && f.until > now()) || (g && g.n >= 50 && g.until > now());
  }
  function noteFail(req, email) {
    for (const k of [failKey(req, email), "*|" + email]) {
      const f = fails.get(k);
      if (!f || f.until < now()) fails.set(k, { n: 1, until: now() + 15 * 60e3 }); else f.n++;
    }
    if (fails.size > 5000) fails.clear();
  }

  // e-mail sending endpoints: at most 10 requests per IP per hour, so nobody can flood an inbox
  const sends = new Map();
  function sendLimited(req) {
    const k = clientIp(req), s = sends.get(k);
    if (!s || s.until < now()) { sends.set(k, { n: 1, until: now() + 3600e3 }); if (sends.size > 5000) sends.clear(); return false; }
    return ++s.n > 10;
  }

  function checkPassword(p) {
    return typeof p === "string" && p.length >= 8 && p.length <= 200;
  }
  async function setPassword(u, p) {
    u.salt = crypto.randomBytes(16).toString("hex");
    u.hash = (await scrypt(p, u.salt)).toString("hex");
  }
  async function passwordOk(u, p) {
    if (!u || !u.hash || typeof p !== "string") { await scrypt("x", "dummy-salt-value"); return false; }
    const k = await scrypt(p, u.salt);
    return crypto.timingSafeEqual(k, Buffer.from(u.hash, "hex"));
  }

  // ---- HTTP handlers; each returns [status, body] ----
  async function register(req, b) {
    if (sendLimited(req)) return [429, { error: "too_many" }];
    const email = String(b.email || "").trim().toLowerCase();
    const name = String(b.name || "").trim().slice(0, 80);
    if (!EMAIL_RE.test(email) || email.length > 200) return [400, { error: "bad_email" }];
    if (!name) return [400, { error: "bad_name" }];
    if (!checkPassword(b.password)) return [400, { error: "weak_password" }];
    const existing = findByEmail(email);
    if (existing && existing.verified) return [409, { error: "exists" }];
    // A pending account keeps its first password; only the inbox owner can change it (via reset).
    if (existing) { const mailed = await sendVerify(req, existing); await users.save(); return [201, { ok: true, mailed }]; }
    const first = !users.data.users.some((x) => x.verified);
    const u = { id: crypto.randomBytes(8).toString("hex"), email, name, createdAt: new Date().toISOString() };
    users.data.users.push(u);
    await setPassword(u, b.password);
    // The very first account becomes the administrator and is active at once,
    // because nobody can have set up e-mail sending yet.
    if (first) {
      u.role = "admin"; u.verified = true;
      if (!settings.data.appUrl && !env.APP_URL) { settings.data.appUrl = originOf(req); settings.save(); }
      await users.save();
      audit.log(req, u, "account.register", { role: "admin" });
      return [201, { ok: true, first: true }];
    }
    u.role = ROLES.includes(env.DEFAULT_ROLE) && env.DEFAULT_ROLE !== "admin" ? env.DEFAULT_ROLE : "pending";
    u.verified = false;
    const mailed = await sendVerify(req, u);
    await users.save();
    audit.log(req, u, "account.register", { role: u.role });
    return [201, { ok: true, mailed }];
  }

  async function login(req, res, b) {
    const email = String(b.email || "").trim().toLowerCase();
    if (tooMany(req, email)) { audit.log(req, null, "auth.locked", { email: email.slice(0, 200) }); return [429, { error: "too_many" }]; }
    const u = findByEmail(email);
    if (!(await passwordOk(u, b.password))) { noteFail(req, email); audit.log(req, u || null, "auth.login_failed", { email: email.slice(0, 200) }); return [401, { error: "bad_login" }]; }
    if (!u.verified) return [403, { error: "unverified" }];
    if (mfaOn(u)) {
      const t = token();
      for (const [k, x] of mfaTickets) if (x.exp < now()) mfaTickets.delete(k);
      mfaTickets.set(sha(t), { uid: u.id, exp: now() + MFA_TICKET_MIN * 60e3, tries: 0 });
      return [200, { mfa: true, ticket: t }];
    }
    fails.delete(failKey(req, email));
    u.lastLogin = new Date().toISOString(); users.save();
    startSession(req, res, u);
    audit.log(req, u, "auth.login");
    return [200, publicUser(u)];
  }

  // ---- two-step sign-in (authenticator app) ----
  const mfaTickets = new Map();
  // A 6-digit code from the app, or one of the recovery codes (each works once). Returns "totp", "recovery" or null.
  function useCode(u, code) {
    const step = totp.checkCode(u.mfa.secret, code, u.mfa.lastStep || 0);
    if (step != null) { u.mfa.lastStep = step; return "totp"; }
    const h = totp.normRecovery(code).length === 8 ? totp.hashRecovery(code) : null;
    const i = h ? (u.mfa.recovery || []).indexOf(h) : -1;
    if (i >= 0) { u.mfa.recovery.splice(i, 1); return "recovery"; }
    return null;
  }
  // inside a signed-in session a code may be the one just used to sign in (no replay to guard against there)
  function confirmCode(u, code) {
    if (totp.checkCode(u.mfa.secret, code, 0) != null) return true;
    return useCode(u, code) === "recovery";
  }
  async function loginMfa(req, res, b) {
    const key = sha(String(b.ticket || ""));
    const tk = mfaTickets.get(key);
    const u = tk && tk.exp > now() && findById(tk.uid);
    if (!u || !mfaOn(u)) { mfaTickets.delete(key); return [400, { error: "bad_ticket" }]; }
    if (tooMany(req, u.email) || tk.tries >= 5) { mfaTickets.delete(key); audit.log(req, u, "auth.locked", { email: u.email }); return [429, { error: "too_many" }]; }
    const how = useCode(u, b.code);
    if (!how) { tk.tries++; noteFail(req, u.email); audit.log(req, u, "auth.mfa_failed"); return [401, { error: "bad_code" }]; }
    mfaTickets.delete(key);
    fails.delete(failKey(req, u.email));
    u.lastLogin = new Date().toISOString(); await users.save();
    startSession(req, res, u);
    audit.log(req, u, "auth.login", { mfa: how });
    if (how === "recovery") audit.log(req, u, "auth.mfa_recovery_used", { left: u.mfa.recovery.length });
    return [200, publicUser(u)];
  }

  // setting up the app: a new secret is held aside until the user proves the app shows the right code
  async function mfaSetup(req, me) {
    if (mfaOn(me)) return [400, { error: "mfa_on" }];
    const secret = totp.newSecret();
    me.mfaPending = { secret, exp: now() + MFA_SETUP_MIN * 60e3 };
    await users.save();
    const uri = totp.otpauthUri("AON", me.email, secret);
    return [200, { secret, uri, qr: totp.qrSvg(uri) }];
  }
  async function mfaEnable(req, me, b) {
    if (mfaOn(me)) return [400, { error: "mfa_on" }];
    const p = me.mfaPending;
    if (!p || p.exp < now()) return [400, { error: "mfa_expired" }];
    const step = totp.checkCode(p.secret, b.code);
    if (step == null) return [400, { error: "bad_code" }];
    const codes = totp.newRecoveryCodes();
    me.mfa = { secret: p.secret, lastStep: step, recovery: codes.map(totp.hashRecovery), enabledAt: new Date().toISOString() };
    delete me.mfaPending;
    dropSessions(me.id, req);   // sessions opened with the password alone end; this one stays
    await users.save();
    audit.log(req, me, "account.mfa_on");
    return [200, { ok: true, recovery: codes }];
  }
  async function mfaRecovery(req, me, b) {
    if (!mfaOn(me)) return [400, { error: "mfa_off" }];
    if (!confirmCode(me, b.code)) return [400, { error: "bad_code" }];
    const codes = totp.newRecoveryCodes();
    me.mfa.recovery = codes.map(totp.hashRecovery);
    await users.save();
    audit.log(req, me, "account.mfa_recovery_new");
    return [200, { ok: true, recovery: codes }];
  }
  async function mfaDisable(req, me, b) {
    if (!mfaOn(me)) return [400, { error: "mfa_off" }];
    if (mfaRoles().includes(me.role)) return [400, { error: "mfa_required" }];
    if (!(await passwordOk(me, b.password))) return [400, { error: "bad_current" }];
    if (!confirmCode(me, b.code)) return [400, { error: "bad_code" }];
    delete me.mfa;
    await users.save();
    audit.log(req, me, "account.mfa_off");
    return [200, { ok: true }];
  }

  function logout(req, res) {
    const t = parseCookies(req)[COOKIE];
    const u = currentUser(req);
    if (t) { delete sessions.data[sha(t)]; sessions.save(); }
    if (u) audit.log(req, u, "auth.logout");
    res.setHeader("Set-Cookie", cookieHeader(req, "", 0));
    return [200, { ok: true }];
  }

  async function resend(req, b) {
    if (sendLimited(req)) return [429, { error: "too_many" }];
    const u = findByEmail(String(b.email || "").trim().toLowerCase());
    if (u && !u.verified) { await sendVerify(req, u); await users.save(); }
    return [200, { ok: true, mailReady: mailReady() }];
  }

  async function forgot(req, b) {
    if (sendLimited(req)) return [429, { error: "too_many" }];
    const u = findByEmail(String(b.email || "").trim().toLowerCase());
    if (u) { await sendReset(req, u); await users.save(); audit.log(req, u, "account.reset_request"); }
    return [200, { ok: true, mailReady: mailReady() }];
  }

  async function reset(req, b) {
    const t = String(b.token || "");
    const u = t && users.data.users.find((x) => x.resetHash === sha(t) && x.resetExp > now());
    if (!u) return [400, { error: "bad_token" }];
    if (!checkPassword(b.password)) return [400, { error: "weak_password" }];
    await setPassword(u, b.password);
    delete u.resetHash; delete u.resetExp;
    // the link reached the inbox, so it also proves the address
    if (!u.verified) { u.verified = true; delete u.verifyHash; delete u.verifyExp; }
    dropSessions(u.id);
    await users.save();
    audit.log(req, u, "account.reset");
    return [200, { ok: true }];
  }

  async function verify(t, req) {
    const u = t && users.data.users.find((x) => x.verifyHash === sha(String(t)) && x.verifyExp > now());
    if (!u) return false;
    u.verified = true; delete u.verifyHash; delete u.verifyExp;
    await users.save();
    audit.log(req, u, "account.verify");
    return true;
  }

  async function changePassword(req, me, b) {
    if (!(await passwordOk(me, b.current))) return [400, { error: "bad_current" }];
    if (!checkPassword(b.password)) return [400, { error: "weak_password" }];
    await setPassword(me, b.password);
    dropSessions(me.id, req);
    await users.save();
    audit.log(req, me, "account.password");
    return [200, { ok: true }];
  }

  // ---- admin ----
  const listUsers = () => [200, users.data.users.map(publicUser)];
  // an admin makes an account directly: it is active at once (no verification e-mail) with the role the admin picks
  async function createUser(req, me, b) {
    const email = String(b.email || "").trim().toLowerCase();
    const name = String(b.name || "").trim().slice(0, 80);
    if (!EMAIL_RE.test(email) || email.length > 200) return [400, { error: "bad_email" }];
    if (!name) return [400, { error: "bad_name" }];
    if (!ROLES.includes(b.role)) return [400, { error: "bad_role" }];
    if (!checkPassword(b.password)) return [400, { error: "weak_password" }];
    if (findByEmail(email)) return [409, { error: "email_taken" }];
    const u = { id: crypto.randomBytes(8).toString("hex"), email, name, role: b.role, verified: true, createdAt: new Date().toISOString(), createdBy: me.id };
    await setPassword(u, b.password);
    users.data.users.push(u);
    await users.save();
    audit.log(req, me, "admin.create_user", { target: target(u), role: u.role });
    return [201, publicUser(u)];
  }
  const target = (u) => ({ id: u.id, name: u.name, email: u.email });
  async function updateUser(req, me, id, b) {
    const u = findById(id);
    if (!u) return [404, { error: "not_found" }];
    if (b.role !== undefined) {
      if (!ROLES.includes(b.role)) return [400, { error: "bad_role" }];
      if (u.role === "admin" && b.role !== "admin" && admins().length <= 1 && u.verified) return [400, { error: "last_admin" }];
      if (u.role !== b.role) audit.log(req, me, "admin.role", { target: target(u), from: u.role, to: b.role });
      u.role = b.role;
    }
    // an admin sets a new password for someone else (your own goes through "Change password", which asks for the current one)
    if (b.password !== undefined) {
      if (u.id === me.id) return [400, { error: "self" }];
      if (!checkPassword(b.password)) return [400, { error: "weak_password" }];
      await setPassword(u, b.password);
      delete u.resetHash; delete u.resetExp;
      dropSessions(u.id);   // the user is signed out everywhere and signs in with the new password
      audit.log(req, me, "admin.password", { target: target(u) });
    }
    if (b.resetMfa === true && (u.mfa || u.mfaPending)) {
      if (u.id === me.id) return [400, { error: "self" }];
      delete u.mfa; delete u.mfaPending; dropSessions(u.id);
      audit.log(req, me, "admin.mfa_reset", { target: target(u) });
    }
    if (b.verified === true && !u.verified) { u.verified = true; delete u.verifyHash; delete u.verifyExp; audit.log(req, me, "admin.verify", { target: target(u) }); }
    await users.save();
    return [200, publicUser(u)];
  }
  async function deleteUser(req, me, id) {
    const u = findById(id);
    if (!u) return [404, { error: "not_found" }];
    if (u.id === me.id) return [400, { error: "self" }];
    if (u.role === "admin" && u.verified && admins().length <= 1) return [400, { error: "last_admin" }];
    users.data.users = users.data.users.filter((x) => x !== u);
    dropSessions(u.id);
    audit.log(req, me, "admin.delete_user", { target: target(u) });
    await users.save();
    return [204, ""];
  }
  function getSettings(req) {
    const s = smtp();
    return [200, { appUrl: appUrl(req), mfaRoles: mfaRoles(), lastMail, smtp: { host: s.host, port: s.port || "", secure: s.secure, user: s.user, from: s.from, hasPass: !!s.pass }, mailReady: mailReady() }];
  }
  async function putSettings(req, me, b) {
    audit.log(req, me, "admin.settings", { fields: [b.appUrl !== undefined ? "appUrl" : "", b.smtp ? "smtp" : "", b.mfaRoles ? "mfa" : ""].filter(Boolean) });
    if (b.mfaRoles !== undefined) {
      if (!Array.isArray(b.mfaRoles)) return [400, { error: "bad_roles" }];
      settings.data.mfaRoles = MFA_ROLES.filter((r) => b.mfaRoles.includes(r));
    }
    if (b.appUrl !== undefined) {
      const v = String(b.appUrl || "").trim();
      if (v && !/^https?:\/\/[^\s/]+(\/[^\s]*)?$/i.test(v)) return [400, { error: "bad_url" }];
      settings.data.appUrl = v;
    }
    if (b.smtp) {
      const old = settings.data.smtp || {}, s = b.smtp;
      settings.data.smtp = {
        host: String(s.host || "").trim(), port: +s.port || "", secure: !!s.secure,
        user: String(s.user || "").trim(), from: String(s.from || "").trim(),
        // a blank password field keeps the saved one
        pass: s.pass ? String(s.pass) : old.pass || "",
      };
    }
    await settings.save();
    return getSettings(req);
  }
  // A failed send answers 200 with ok:false: a 5xx would be replaced by the reverse proxy's
  // own error page (Cloudflare and others), hiding the SMTP error from the admin.
  async function testMail(req, me) {
    if (!mailReady()) return [200, { ok: false, error: "mail_failed", detail: "SMTP not configured" }];
    try {
      await sendMail(smtp(), { to: me.email, subject: "AON: ทดสอบการส่งอีเมล / Test e-mail", html: "<p>ระบบส่งอีเมลของ AON ใช้งานได้แล้ว<br>AON can send e-mail.</p>", text: "ระบบส่งอีเมลของ AON ใช้งานได้แล้ว\nAON can send e-mail.\n" });
      lastMail = { at: new Date().toISOString(), ok: true, to: me.email, kind: "test" };
      audit.log(req, me, "mail.sent", { to: me.email, kind: "test" });
      return [200, { ok: true }];
    } catch (e) {
      lastMail = { at: new Date().toISOString(), ok: false, to: me.email, kind: "test", error: String(e.message).slice(0, 300) };
      audit.log(req, me, "mail.failed", { to: me.email, kind: "test", error: lastMail.error });
      console.error(`[netplan] test mail to ${me.email} failed: ${e.message}`);
      return [200, { ok: false, error: "mail_failed", detail: lastMail.error }];
    }
  }

  return {
    ROLES, currentUser, sessionActive, publicUser, register, login, logout, resend, forgot, reset, verify, changePassword,
    listUsers, createUser, updateUser, deleteUser, getSettings, putSettings, testMail,
    loginMfa, mfaSetup, mfaEnable, mfaRecovery, mfaDisable, mfaSetupNeeded,
    hasUsers: () => users.data.users.some((u) => u.verified), mailReady,
  };
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// node server.js reset-mfa <email>: turns MFA off for one account (run inside the container, then restart it).
function resetMfaCli(dataDir, email) {
  const file = path.join(dataDir, "auth", "users.json");
  const data = JSON.parse(fs.readFileSync(file, "utf8"));
  const u = (data.users || []).find((x) => x.email === String(email || "").trim().toLowerCase());
  if (!u) return false;
  delete u.mfa; delete u.mfaPending;
  fs.writeFileSync(file + ".tmp", JSON.stringify(data, null, 2), { mode: 0o600 });
  fs.renameSync(file + ".tmp", file);
  return true;
}

module.exports = { createAuth, resetMfaCli };
