import fs from "node:fs/promises";
import path from "node:path";
import { verifyFileToken, findAccount, teacherConfig } from "./app.js";

/* Захищена видача PDF-матеріалів.
   Учень: шпаргалка, домашнє завдання й Precvičovanie лише відкритих йому уроків + довідник для учнів.
   Лектор: усе (презентації, тести з ключами, довідники). */
const DIR = path.join(process.cwd(), "api", "_files");

/* Перший урок кожного модуля (A1: модулі 1–4 по 6 уроків, модуль 5 — уроки 25–30).
   Новий модуль → додайте сюди номер його першого уроку (так само, як mod у LESSONS в index.html). */
const MODULE_STARTS = [1, 7, 13, 19, 25, 31, 37];
/* Курс «Prijímačky»: уроки 101+ (у курсі — Lekcia 1, 2…), модулі 21–26 = блоки A–F.
   Перший урок кожного блоку → номер модуля (так само, як mod у LESSONS в index.html). */
const PRIJ_STARTS = [[101, 21], [103, 22], [110, 23], [112, 24], [113, 25], [115, 26]];
/* Святкові спецуроки (201+, Vianoce…) — модуль 30, основний курс. */
const moduleOf = (n) => n > 200 ? 30 : n > 100 ? PRIJ_STARTS.filter((x) => x[0] <= n).pop()[1] : MODULE_STARTS.filter((x) => x <= n).length;
const courseOf = (n) => (n > 100 && n <= 200 ? "prij" : "main");
const accCourses = (acc) => (Array.isArray(acc.courses) && acc.courses.length ? acc.courses : ["main"]);

function page(res, code, msg) {
  res.statusCode = code;
  res.setHeader("content-type", "text/html; charset=utf-8");
  res.setHeader("cache-control", "no-store");
  res.end(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Slovak Learn</title><body style="font-family:system-ui,sans-serif;background:#F3F6FC;color:#0F3271;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px"><div style="max-width:420px;background:#fff;border-top:6px solid #FFD25A;padding:24px"><b style="font-size:18px">Slovak Learn</b><p>${msg}</p></div>`);
}

export default async function handler(req, res) {
  try {
    const url = new URL(req.url, "http://x");
    const f = String(url.searchParams.get("f") || "");
    const tok = verifyFileToken(url.searchParams.get("t"));
    if (!/^[a-z0-9-]{2,40}$/.test(f)) return page(res, 404, "Файл не знайдено.");
    if (!tok) return page(res, 401, "Посилання застаріло. Оновіть сторінку платформи й відкрийте матеріал ще раз.");

    let ok = false;
    if (tok.r === "t") {
      const cfg = await teacherConfig();
      ok = (cfg.v || 1) === tok.pv;
    } else if (tok.r === "s") {
      const acc = await findAccount(tok.id);
      if (acc && (acc.pv || 1) === tok.pv) {
        const m = f.match(/^l(\d{1,3})-(tahak|domaca-uloha|precvicovanie)$/);
        const hidden = (acc.hide || []).map(Number);
        ok = f === "prirucka-student" || (!!m && accCourses(acc).includes(courseOf(+m[1])) && (acc.unlocked || [1]).map(Number).includes(+m[1]) && !hidden.includes(moduleOf(+m[1])) && (acc.mopen || []).includes(({ tahak: "c", "domaca-uloha": "h", precvicovanie: "p" })[m[2]] + (+m[1])));
      }
    }
    if (!ok) return page(res, 403, "Цей матеріал вам ще недоступний. Його відкриє лектор після заняття.");

    let buf;
    try { buf = await fs.readFile(path.join(DIR, f + ".pdf")); } catch { return page(res, 404, "Файл не знайдено."); }
    res.statusCode = 200;
    res.setHeader("content-type", "application/pdf");
    res.setHeader("content-disposition", `inline; filename="${f}.pdf"`);
    res.setHeader("cache-control", "private, no-store");
    res.setHeader("x-robots-tag", "noindex, nofollow");
    res.end(buf);
  } catch (e) {
    return page(res, 500, "Помилка сервера. Спробуйте пізніше.");
  }
}
