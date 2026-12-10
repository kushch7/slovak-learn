import { put, list, del } from "@vercel/blob";
import crypto from "node:crypto";

const SECRET = process.env.SESSION_SECRET || "";
const KEY = crypto.createHash("sha256").update(process.env.DATA_KEY || "").digest();
const LESSONS = Array.from({ length: 60 }, (_, i) => i + 1).concat(Array.from({ length: 30 }, (_, i) => i + 101));
/* Курси: main — основний (уроки 1–100), prij — «Prijímačky» (уроки 101+) */
const COURSES = ["main", "prij"];
const cleanCourses = (arr) => { const c = [...new Set((Array.isArray(arr) ? arr : []).map(String).filter((x) => COURSES.includes(x)))]; return c.length ? COURSES.filter((x) => c.includes(x)) : ["main"]; };

/* ---------- encryption: every stored record is AES-256-GCM encrypted ---------- */
function enc(obj) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", KEY, iv);
  const d = Buffer.concat([c.update(JSON.stringify(obj), "utf8"), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), d]).toString("base64");
}
function dec(s) {
  const b = Buffer.from(s, "base64");
  const c = crypto.createDecipheriv("aes-256-gcm", KEY, b.subarray(0, 12));
  c.setAuthTag(b.subarray(12, 28));
  return JSON.parse(Buffer.concat([c.update(b.subarray(28)), c.final()]).toString("utf8"));
}

/* ---------- blob storage: one folder per record, newest blob wins ---------- */
async function listAll(prefix) {
  let out = [], cursor;
  do {
    const r = await list({ prefix, cursor, limit: 1000 });
    out = out.concat(r.blobs);
    cursor = r.hasMore ? r.cursor : undefined;
  } while (cursor);
  return out;
}
const newest = (bl) => bl.slice().sort((a, b) => new Date(b.uploadedAt) - new Date(a.uploadedAt))[0];
async function fetchBlob(b) {
  const r = await fetch(b.url, { cache: "no-store" });
  if (!r.ok) throw new Error("blob fetch " + r.status);
  return dec(await r.text());
}
async function readOne(folder) {
  const bl = await listAll(folder);
  return bl.length ? fetchBlob(newest(bl)) : null;
}
async function writeOne(folder, obj) {
  const before = await listAll(folder);
  await put(folder + "d.txt", enc(obj), { access: "public", addRandomSuffix: true, contentType: "text/plain" });
  if (before.length) await del(before.map((b) => b.url));
}
async function removeAll(folder) {
  const bl = await listAll(folder);
  if (bl.length) await del(bl.map((b) => b.url));
}
async function readGroup(prefix) {
  const bl = await listAll(prefix);
  const groups = {};
  for (const b of bl) {
    const id = b.pathname.slice(prefix.length).split("/")[0];
    if (!groups[id] || new Date(b.uploadedAt) > new Date(groups[id].uploadedAt)) groups[id] = b;
  }
  const ids = Object.keys(groups);
  const vals = await Promise.all(ids.map((id) => fetchBlob(groups[id]).catch(() => null)));
  const out = {};
  ids.forEach((id, i) => { if (vals[i]) out[id] = vals[i]; });
  return out;
}
const accPath = (id) => `accounts/${id}/`;
const progPath = (id) => `progress/${id}/`;
const leadPath = (id) => `leads/${id}/`;
const LEAD_CH = ["telegram", "instagram", "whatsapp", "viber", "email", "phone"];
const LEAD_ST = ["new", "contacted", "booked", "student", "closed"];

/* ---------- passwords & tokens ---------- */
function hashPass(p) {
  const salt = crypto.randomBytes(16);
  return salt.toString("hex") + ":" + crypto.scryptSync(p, salt, 32).toString("hex");
}
function checkPass(p, stored) {
  if (!stored || !stored.includes(":")) return false;
  const [s, h] = stored.split(":");
  const calc = crypto.scryptSync(p, Buffer.from(s, "hex"), 32);
  const want = Buffer.from(h, "hex");
  return want.length === calc.length && crypto.timingSafeEqual(want, calc);
}
const b64u = (s) => Buffer.from(s).toString("base64url");
function sign(payload) {
  const body = b64u(JSON.stringify(payload));
  return body + "." + crypto.createHmac("sha256", SECRET).update(body).digest("base64url");
}
function verify(header) {
  if (!header || !header.startsWith("Bearer ")) return null;
  const [body, sig] = header.slice(7).split(".");
  if (!body || !sig) return null;
  const want = crypto.createHmac("sha256", SECRET).update(body).digest("base64url");
  if (sig.length !== want.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(want))) return null;
  try {
    const p = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    return p.exp > Date.now() ? p : null;
  } catch { return null; }
}
const DAY = 86400000;
/* короткий токен лише для відкриття PDF-матеріалів (посилання в новій вкладці) */
const fileToken = (r, id, pv) => sign({ r, id, pv, f: 1, exp: Date.now() + DAY });
function verifyFileToken(t) {
  const [body, sig] = String(t || "").split(".");
  if (!SECRET || !body || !sig) return null;
  const want = crypto.createHmac("sha256", SECRET).update(body).digest("base64url");
  if (sig.length !== want.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(want))) return null;
  try { const p = JSON.parse(Buffer.from(body, "base64url").toString("utf8")); return p.f === 1 && p.exp > Date.now() ? p : null; } catch { return null; }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const publicAcc = (a) => ({ id: a.id, name: a.name, login: a.login, createdAt: a.createdAt, note: a.note || "", unlocked: a.unlocked || [1], tcfg: a.tcfg || {}, hide: a.hide || [], mopen: a.mopen || [], courses: cleanCourses(a.courses), demo: !!a.demo, terms: a.terms || null, log: a.log || [], pay: a.pay || [] });
const cleanLessons = (arr) => {
  const list = Array.isArray(arr) ? arr : [];
  const lessons = [...new Set(list.map(Number).filter((n) => LESSONS.includes(n)))].sort((a, b) => a - b);
  const tests = [...new Set(list.filter((x) => typeof x === "string" && /^t(\d{1,2}|a1|a2|b1|b2)$/.test(x)))].sort();
  return [...lessons, ...tests];
};
const cleanTcfg = (o) => {
  const out = {};
  if (!o || typeof o !== "object") return out;
  for (const [k, v] of Object.entries(o).slice(0, 20)) {
    if (!/^t(\d{1,2}|a1|a2|b1|b2)$/.test(k) || !v || typeof v !== "object") continue;
    out[k] = { tries: Math.max(0, Math.min(9, Math.round(+v.tries || 0))), min: Math.max(0, Math.min(240, Math.round(+v.min || 0))) };
  }
  return out;
};
/* журнал занять і оплат (бачить лише лектор) */
const JID = /^[a-z0-9]{4,16}$/, JDATE = /^\d{4}-\d{2}-\d{2}$/;
const cleanLog = (arr) => (Array.isArray(arr) ? arr : []).slice(-600).filter((x) => x && JID.test(String(x.id)) && JDATE.test(String(x.d)))
  .map((x) => ({ id: String(x.id), d: String(x.d), n: Math.max(0, Math.min(200, parseInt(x.n, 10) || 0)), note: String(x.note || "").slice(0, 300) }));
const cleanPay = (arr) => (Array.isArray(arr) ? arr : []).slice(-300).filter((x) => x && JID.test(String(x.id)) && JDATE.test(String(x.d)))
  .map((x) => ({ id: String(x.id), d: String(x.d), cnt: Math.max(1, Math.min(100, parseInt(x.cnt, 10) || 1)), sum: Math.max(0, Math.min(100000, Math.round((+x.sum || 0) * 100) / 100)), note: String(x.note || "").slice(0, 200) }));
const validLogin = (l) => /^[a-z0-9._-]{3,30}$/.test(l);
/* спроби тесту: останні 5 + найкраща, навіть якщо вона старіша (порядок — хронологічний) */
function keepAtt(a) {
  let bi = -1, bp = -1;
  a.forEach((x, i) => { const pc = (+x.n ? (+x.s || 0) / +x.n : 0); if (pc >= bp) { bp = pc; bi = i; } });
  const last = a.slice(-5);
  return bi >= 0 && bi < a.length - 5 ? [a[bi]].concat(last) : last;
}
function cleanProgress(p) {
  p = p && typeof p === "object" ? p : {};
  const out = {
    xp: Math.max(0, Math.min(1e7, Number(p.xp) || 0)),
    days: (Array.isArray(p.days) ? p.days : []).filter((d) => /^\d{4}-\d{2}-\d{2}$/.test(d)).slice(-90),
    results: {}, stats: { types: {}, dia: Math.max(0, Number(p.stats && p.stats.dia) || 0) }, mist: {}, updatedAt: Date.now()
  };
  out.tests = {};
  for (const [k, t] of Object.entries((p.tests && typeof p.tests === "object") ? p.tests : {}).slice(0, 20)) {
    if (!/^[a-z0-9-]{2,30}$/.test(k) || !t || !Array.isArray(t.att)) continue;
    out.tests[k] = { open: Math.max(0, Math.min(Date.now() + 86400000, +t.open || 0)), att: keepAtt(t.att.filter((x) => x && typeof x === "object")).map((x) => ({
      at: +x.at || Date.now(), d: Math.max(0, Math.min(86400, Math.round(+x.d || 0))), auto: !!x.auto, cut: !!x.cut, s: Math.max(0, Math.min(500, +x.s || 0)), n: Math.max(0, Math.min(500, Math.round(+x.n || 0))),
      a: (Array.isArray(x.a) ? x.a : []).slice(0, 200).map((r) => [String(Array.isArray(r) ? r[0] : "").slice(0, 80), Math.max(0, Math.min(1, +(Array.isArray(r) ? r[1] : 0) || 0))])
    })) };
  }
  for (const [k, t] of Object.entries((p.mist && typeof p.mist === "object") ? p.mist : {}).slice(0, 300)) {
    if (/^[a-z0-9-]{2,30}\.\d{1,3}$/.test(k) && Number.isFinite(+t)) out.mist[k] = +t;
  }
  for (const [k, r] of Object.entries(p.results || {}).slice(0, 200)) {
    if (!/^[a-z0-9-]{2,30}$/.test(k) || !r) continue;
    out.results[k] = { best: Math.min(100, Math.max(0, +r.best || 0)), last: Math.min(100, Math.max(0, +r.last || 0)), tries: Math.max(0, +r.tries || 0), at: +r.at || Date.now() };
  }
  /* аватар: куплені речі (slot:id) і що вдягнено */
  const av = p.av && typeof p.av === "object" ? p.av : {};
  out.av = { own: [...new Set((Array.isArray(av.own) ? av.own : []).map(String).filter((x) => /^[a-z]{2,5}:[a-z0-9]{1,12}$/.test(x)))].slice(0, 200), wear: {}, at: Math.max(0, Math.min(Date.now() + 86400000, +av.at || 0)) };
  for (const k of ["skin", "hair", "hcol", "top", "hat", "acc", "bg"]) { const v = av.wear && av.wear[k]; if (typeof v === "string" && /^[a-z0-9]{1,12}$/.test(v)) out.av.wear[k] = v; }
  for (const [k, t] of Object.entries((p.stats && p.stats.types) || {}).slice(0, 20)) {
    if (/^[a-z]{2,10}$/.test(k) && t) out.stats.types[k] = { c: Math.max(0, +t.c || 0), n: Math.max(0, +t.n || 0) };
  }
  return out;
}
async function teacherConfig() {
  let cfg = await readOne("config/teacher/");
  if (!cfg) {
    cfg = { login: (process.env.TEACHER_LOGIN || "lektor").toLowerCase(), pass: hashPass(process.env.TEACHER_PASSWORD || crypto.randomBytes(24).toString("hex")), v: 1 };
    await writeOne("config/teacher/", cfg);
  }
  return cfg;
}
async function allAccounts() {
  const g = await readGroup("accounts/");
  return Object.values(g);
}
async function findAccount(id) {
  if (!/^s_[a-z0-9]{10}$/.test(String(id || ""))) return null;
  return readOne(accPath(id));
}

/* ---------- handler ---------- */
function send(res, code, obj) {
  res.statusCode = code;
  res.setHeader("content-type", "application/json; charset=utf-8");
  res.setHeader("cache-control", "no-store");
  res.end(JSON.stringify(obj));
}

export { verifyFileToken, findAccount, teacherConfig };

export default async function handler(req, res) {
  try {
    if (req.method === "GET") {
      const checks = {
        SESSION_SECRET: !!SECRET,
        DATA_KEY: !!process.env.DATA_KEY,
        TEACHER_PASSWORD: !!process.env.TEACHER_PASSWORD,
        BLOB_READ_WRITE_TOKEN: !!process.env.BLOB_READ_WRITE_TOKEN
      };
      let storage = "not tested";
      if (checks.BLOB_READ_WRITE_TOKEN) {
        try { await list({ limit: 1 }); storage = "ok"; } catch (e) { storage = "error: " + String(e && e.message || e).slice(0, 200); }
      }
      return send(res, 200, { server: "ok", checks, storage });
    }
    if (req.method !== "POST") return send(res, 405, { error: "method" });
    if (!SECRET || !process.env.DATA_KEY) return send(res, 500, { error: "config" });
    if (!process.env.BLOB_READ_WRITE_TOKEN) return send(res, 500, { error: "storage" });
    let body = req.body;
    if (typeof body === "string") { try { body = JSON.parse(body || "{}"); } catch { body = {}; } }
    body = body || {};
    const action = body.action;
    const auth = verify(req.headers.authorization);

    if (action === "login") {
      const login = String(body.login || "").trim().toLowerCase(), pass = String(body.pass || "");
      if (body.role === "teacher") {
        const cfg = await teacherConfig();
        if (login !== cfg.login || !checkPass(pass, cfg.pass)) { await sleep(600); return send(res, 401, { error: "bad" }); }
        return send(res, 200, { role: "teacher", login: cfg.login, token: sign({ r: "t", v: cfg.v || 1, exp: Date.now() + 14 * DAY }), ft: fileToken("t", null, cfg.v || 1) });
      }
      const acc = (await allAccounts()).find((a) => a.login === login);
      if (!acc || !checkPass(pass, acc.pass)) { await sleep(600); return send(res, 401, { error: "bad" }); }
      // Згода з Умовами використання матеріалів: обов'язкова при кожному вході учня, дата першого прийняття версії зберігається
      if (body.agree !== true) return send(res, 400, { error: "terms" });
      const tv = Math.max(1, Math.min(99, parseInt(body.tv, 10) || 1));
      if (!acc.terms || acc.terms.v !== tv) { acc.terms = { v: tv, at: Date.now() }; await writeOne(accPath(acc.id), acc); }
      const progress = await readOne(progPath(acc.id));
      return send(res, 200, { role: "student", id: acc.id, name: acc.name, unlocked: acc.unlocked || [1], tcfg: acc.tcfg || {}, hide: acc.hide || [], mopen: acc.mopen || [], courses: cleanCourses(acc.courses), progress, token: sign({ r: "s", id: acc.id, pv: acc.pv || 1, exp: Date.now() + 60 * DAY }), ft: fileToken("s", acc.id, acc.pv || 1) });
    }

    /* ----- public: request from the level test (no login) ----- */
    if (action === "lead") {
      if (body.hp) return send(res, 200, { ok: true });
      const str = (v, n) => String(v == null ? "" : v).trim().slice(0, n);
      const name = str(body.name, 80), contact = str(body.contact, 120);
      const channel = LEAD_CH.includes(body.channel) ? body.channel : "other";
      if (!name || contact.length < 3 || body.consent !== true) return send(res, 400, { error: "invalid" });
      const r = body.result && typeof body.result === "object" ? body.result : null;
      const lead = {
        id: "d_" + Date.now().toString(36) + crypto.randomBytes(3).toString("hex"),
        name, contact, channel, goal: str(body.goal, 40), when: str(body.when, 200), msg: str(body.msg, 600),
        result: r ? { text: str(r.text, 1500), start: Math.max(0, Math.min(60, parseInt(r.start, 10) || 0)), a2: !!r.a2, level: str(r.level, 40), self: str(r.self, 10) } : null,
        status: "new", note: "", createdAt: Date.now()
      };
      await writeOne(leadPath(lead.id), lead);
      return send(res, 200, { ok: true });
    }

    if (!auth) return send(res, 401, { error: "auth" });

    /* ----- student ----- */
    if (auth.r === "s") {
      const acc = await findAccount(auth.id);
      if (!acc || (acc.pv || 1) !== auth.pv) return send(res, 401, { error: "auth" });
      if (action === "me") {
        const progress = await readOne(progPath(acc.id));
        return send(res, 200, { role: "student", id: acc.id, name: acc.name, unlocked: acc.unlocked || [1], tcfg: acc.tcfg || {}, hide: acc.hide || [], mopen: acc.mopen || [], courses: cleanCourses(acc.courses), progress, ft: fileToken("s", acc.id, acc.pv || 1) });
      }
      if (action === "saveProgress") {
        const data = cleanProgress(body.progress);
        if (JSON.stringify(data).length > 200000) return send(res, 413, { error: "size" });
        await writeOne(progPath(acc.id), data);
        return send(res, 200, { ok: true });
      }
      if (action === "changePassword") {
        const old = String(body.old || ""), pass = String(body.pass || "");
        if (!checkPass(old, acc.pass)) { await sleep(600); return send(res, 400, { error: "badold" }); }
        if (pass.length < 8 || pass.length > 200) return send(res, 400, { error: "short" });
        acc.pass = hashPass(pass); acc.pv = (acc.pv || 1) + 1;
        await writeOne(accPath(acc.id), acc);
        return send(res, 200, { ok: true, token: sign({ r: "s", id: acc.id, pv: acc.pv, exp: Date.now() + 60 * DAY }), ft: fileToken("s", acc.id, acc.pv) });
      }
      return send(res, 403, { error: "forbidden" });
    }

    /* ----- teacher ----- */
    if (auth.r !== "t") return send(res, 401, { error: "auth" });
    const cfg = await teacherConfig();
    if ((cfg.v || 1) !== auth.v) return send(res, 401, { error: "auth" });

    if (action === "me") return send(res, 200, { role: "teacher", login: cfg.login, ft: fileToken("t", null, cfg.v || 1) });
    if (action === "teacherLoad") {
      const [accs, prog, leads] = await Promise.all([allAccounts(), readGroup("progress/"), readGroup("leads/")]);
      return send(res, 200, { accounts: accs.map(publicAcc), progress: prog, leads: Object.values(leads).sort((x, y) => y.createdAt - x.createdAt) });
    }
    if (action === "setLead" || action === "deleteLead") {
      const id = String(body.id || "");
      if (!/^d_[a-z0-9]{8,24}$/.test(id)) return send(res, 400, { error: "invalid" });
      const lead = await readOne(leadPath(id));
      if (!lead) return send(res, 404, { error: "notfound" });
      if (action === "deleteLead") { await removeAll(leadPath(id)); return send(res, 200, { ok: true }); }
      if (LEAD_ST.includes(body.status)) lead.status = body.status;
      if (typeof body.note === "string") lead.note = body.note.slice(0, 2000);
      lead.updatedAt = Date.now();
      await writeOne(leadPath(id), lead);
      return send(res, 200, { ok: true, lead });
    }
    if (action === "createStudent") {
      const name = String(body.name || "").trim().slice(0, 80), login = String(body.login || "").trim().toLowerCase(), pass = String(body.pass || "");
      if (!name || !validLogin(login) || pass.length < 6) return send(res, 400, { error: "invalid" });
      const accs = await allAccounts();
      if (login === cfg.login || accs.some((a) => a.login === login)) return send(res, 409, { error: "exists" });
      const id = "s_" + Array.from(crypto.randomBytes(10)).map((b) => "abcdefghijkmnpqrstuvwxyz23456789"[b % 32]).join("");
      const courses = cleanCourses(body.courses);
      const unlocked = [...(courses.includes("main") ? [1] : []), ...(courses.includes("prij") ? [101] : [])];
      const acc = { id, name, login, pass: hashPass(pass), pv: 1, createdAt: Date.now(), note: "", unlocked, courses, hide: Array.from({ length: 19 }, (_, i) => i + 2).concat([22, 23, 24, 25, 26]), mopen: [] };
      await writeOne(accPath(id), acc);
      return send(res, 200, { account: publicAcc(acc) });
    }
    const acc = body.id ? await findAccount(body.id) : null;
    if (action === "resetPassword") {
      if (!acc || String(body.pass || "").length < 6) return send(res, 400, { error: "invalid" });
      acc.pass = hashPass(String(body.pass)); acc.pv = (acc.pv || 1) + 1;
      await writeOne(accPath(acc.id), acc);
      return send(res, 200, { ok: true });
    }
    if (action === "deleteStudent") {
      if (!acc) return send(res, 404, { error: "notfound" });
      await Promise.all([removeAll(accPath(acc.id)), removeAll(progPath(acc.id))]);
      return send(res, 200, { ok: true });
    }
    if (action === "setHidden") {
      if (!acc) return send(res, 404, { error: "notfound" });
      const mods = Array.isArray(body.mods) ? body.mods : [];
      acc.hide = [...new Set(mods.map(Number).filter((n) => Number.isInteger(n) && n >= 1 && n <= 40))].sort((a, b) => a - b);
      await writeOne(accPath(acc.id), acc);
      return send(res, 200, { ok: true, hide: acc.hide });
    }
    if (action === "setMatOpen") {
      if (!acc) return send(res, 404, { error: "notfound" });
      const keys = Array.isArray(body.keys) ? body.keys : [];
      acc.mopen = [...new Set(keys.map(String).filter((k) => /^[chp]\d{1,3}$/.test(k)))].slice(0, 400).sort();
      await writeOne(accPath(acc.id), acc);
      return send(res, 200, { ok: true, mopen: acc.mopen });
    }
    if (action === "setCourses") {
      if (!acc) return send(res, 404, { error: "notfound" });
      acc.courses = cleanCourses(body.courses);
      await writeOne(accPath(acc.id), acc);
      return send(res, 200, { ok: true, courses: acc.courses });
    }
    if (action === "setTestCfg") {
      if (!acc) return send(res, 404, { error: "notfound" });
      acc.tcfg = cleanTcfg(body.tcfg);
      await writeOne(accPath(acc.id), acc);
      return send(res, 200, { ok: true, tcfg: acc.tcfg });
    }
    if (action === "saveJournal") {
      if (!acc) return send(res, 404, { error: "notfound" });
      acc.log = cleanLog(body.log); acc.pay = cleanPay(body.pay);
      await writeOne(accPath(acc.id), acc);
      return send(res, 200, { ok: true, log: acc.log, pay: acc.pay });
    }
    if (action === "saveNote") {
      if (!acc) return send(res, 404, { error: "notfound" });
      acc.note = String(body.note || "").slice(0, 4000);
      await writeOne(accPath(acc.id), acc);
      return send(res, 200, { ok: true });
    }
    if (action === "setUnlocked") {
      if (!acc) return send(res, 404, { error: "notfound" });
      acc.unlocked = cleanLessons(body.lessons);
      await writeOne(accPath(acc.id), acc);
      return send(res, 200, { ok: true, unlocked: acc.unlocked });
    }
    if (action === "changeTeacher") {
      const login = String(body.login || "").trim().toLowerCase(), pass = String(body.pass || "");
      if (!validLogin(login) || pass.length < 8) return send(res, 400, { error: "invalid" });
      const next = { login, pass: hashPass(pass), v: (cfg.v || 1) + 1 };
      await writeOne("config/teacher/", next);
      return send(res, 200, { role: "teacher", login, token: sign({ r: "t", v: next.v, exp: Date.now() + 14 * DAY }), ft: fileToken("t", null, next.v) });
    }
    return send(res, 400, { error: "unknown" });
  } catch (e) {
    console.error(e);
    const msg = String(e && e.message || e);
    return send(res, 500, { error: /blob|token|store/i.test(msg) ? "storage" : "server", detail: msg.slice(0, 200) });
  }
}
