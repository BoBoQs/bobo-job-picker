#!/usr/bin/env node
// CDP + Human-layer browser bridge for bobo-job-picker.
// Connects to Chrome CDP (default http://127.0.0.1:9223), enforces fail-closed
// exit gate (default http://127.0.0.1:18088), delegates mouse/keyboard/scroll/
// 5-step non-repeating actions to human.mjs (ghost-cursor + puppeteer-core),
// and NEVER sends resumes.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { pathToFileURL } from "node:url";

const execFileAsync = promisify(execFile);

const DEFAULT_CDP_URL = process.env.BOBO_CDP_URL || "http://127.0.0.1:9223";
const DEFAULT_EXIT_PROXY = process.env.BOBO_EXIT_PROXY || "http://127.0.0.1:18088";
const EXIT_CHECK_URL = process.env.BOBO_EXIT_CHECK_URL || "https://www.baidu.com";
const DEFAULT_CITY_CODE = process.env.BOBO_CITY_CODE || "101280600"; // Shenzhen

const NATURAL_ACTIONS = [
  "idle_wander",
  "scroll_read_down",
  "scroll_peek_back",
  "blank_hover_pause",
  "short_think_pause",
  "slow_drift_scan",
  "scroll_nudge_settle",
];

const RISK_FLAGS = [
  "请完成安全验证", "滑块验证", "拖动滑块", "访问异常", "操作频繁",
  "账号异常", "请先登录", "扫码登录", "验证码登录", "当前IP",
  "网络环境存在风险", "安全验证", "人机验证", "verify-slider", "captcha",
];

const QUOTA_PATTERNS = [
  "今日沟通次数", "沟通次数已达上限", "沟通已达上限", "今日沟通已达上限",
  "打招呼次数", "今日打招呼", "操作过于频繁", "操作频繁，请稍后再试",
  "今日主动沟通", "沟通上限", "次数已用完", "明日再来",
];

class StopError extends Error {
  constructor(msg, kind = "stop") {
    super(msg);
    this.name = "StopError";
    this.kind = kind;
  }
}

function resolveHumanMjsPath(overridePath = "") {
  const candidates = [];
  if (overridePath) candidates.push(overridePath);
  if (process.env.BOBO_HUMAN_MJS) candidates.push(process.env.BOBO_HUMAN_MJS);
  if (process.env.BOBO_HUMAN_DIR) {
    candidates.push(path.join(process.env.BOBO_HUMAN_DIR, "human.mjs"));
  }
  candidates.push(path.join(os.homedir(), "agent-browser", "human", "human.mjs"));
  for (const p of candidates) {
    if (p && fs.existsSync(p)) return path.resolve(p);
  }
  return "";
}

async function loadHumanLayer(overridePath = "") {
  const humanPath = resolveHumanMjsPath(overridePath);
  if (!humanPath) {
    throw new Error(
      "human.mjs not found; set BOBO_HUMAN_MJS or BOBO_HUMAN_DIR to the directory containing human.mjs and node_modules"
    );
  }
  const mod = await import(pathToFileURL(humanPath).href);
  return { mod, humanPath, humanDir: path.dirname(humanPath) };
}

async function checkFrpRegistered() {
  // FRP 手机国内出口硬门禁：手机 frpc 注册口 18086 必须监听，断线停手绝不直连。
  const port = Number(process.env.BOBO_FRP_PORT || 18086);
  if (!(port > 0)) return { ok: true, port, skipped: true };
  const net = await import("node:net");
  return new Promise((resolve) => {
    const sock = net.createConnection({ host: "127.0.0.1", port });
    const done = (ok) => { try { sock.destroy(); } catch {} resolve({ ok, port, listen: ok }); };
    sock.setTimeout(3000);
    sock.once("connect", () => done(true));
    sock.once("timeout", () => done(false));
    sock.once("error", () => done(false));
  });
}

async function checkExitGate(proxyUrl = DEFAULT_EXIT_PROXY, humanMod = null) {
  const frp = await checkFrpRegistered();
  if (!frp.ok) {
    throw new StopError(`FRP 手机出口断（18086 无监听），停手不直连`, "frp_down");
  }
  if (proxyUrl === "http://127.0.0.1:18088" && humanMod && typeof humanMod.checkDomesticExit === "function") {
    const code = await humanMod.checkDomesticExit();
    return { ok: code === "200", code, proxy: proxyUrl, via: "human.mjs", frp };
  }
  const { stdout } = await execFileAsync("curl", [
    "-s", "-m", "8",
    "--noproxy", "",
    "-x", proxyUrl,
    "-o", "/dev/null",
    "-w", "%{http_code}",
    EXIT_CHECK_URL,
  ]).catch((e) => ({ stdout: String(e.stdout || "000") }));
  const code = String(stdout || "000").trim();
  if (code !== "200") {
    throw new StopError(`exit gate failed: code=${code} via ${proxyUrl}`, "exit_gate");
  }
  return { ok: true, code, proxy: proxyUrl, via: "curl", frp };
}

async function connectBrowser(cdpUrl, humanLayer) {
  if (cdpUrl === "http://127.0.0.1:9223" && typeof humanLayer.mod.connect === "function") {
    return humanLayer.mod.connect();
  }
  const pupPath = path.join(humanLayer.humanDir, "node_modules", "puppeteer-core", "lib", "esm", "puppeteer", "puppeteer-core.js");
  if (!fs.existsSync(pupPath)) {
    throw new Error(`custom CDP URL requires puppeteer-core under ${humanLayer.humanDir}/node_modules`);
  }
  const pup = await import(pathToFileURL(pupPath).href);
  const launcher = pup.default || pup;
  return launcher.connect({ browserURL: cdpUrl, defaultViewport: null });
}

async function checkFlags(page) {
  return page.evaluate((pats) => {
    const txt = document.body ? document.body.innerText || "" : "";
    const flags = pats.filter((p) => txt.includes(p));
    const hasCaptchaEl = !!document.querySelector(
      ".verify-slider, .captcha, #nc_1_wrapper, .geetest, .nc-container, [class*=captcha], [class*=verify-wrap]"
    );
    return { flags, hasCaptchaEl, url: location.href, title: document.title };
  }, RISK_FLAGS).catch((e) => ({ err: e.message, flags: [], hasCaptchaEl: false }));
}

async function guardPage(page, H) {
  let f = await checkFlags(page);
  for (let i = 0; i < 2 && f.err; i++) {
    await H.sleep(H.rnd(450, 900));
    f = await checkFlags(page);
  }
  if ((f.flags && f.flags.length) || f.hasCaptchaEl) {
    throw new StopError(`captcha/risk flag: ${JSON.stringify(f)}`, "captcha_or_risk");
  }
  if (f.err) return f;
  const q = await page.evaluate((pats) => {
    const txt = document.body ? document.body.innerText || "" : "";
    return pats.filter((p) => txt.includes(p));
  }, QUOTA_PATTERNS).catch(() => []);
  if (q.length) {
    throw new StopError(`quota/limit flag: ${JSON.stringify(q)}`, "quota_limit");
  }
  return f;
}

async function getJobPage(browser, prefer = "jobs") {
  const pages = await browser.pages();
  const z = pages.filter((p) => (p.url() || "").includes("zhipin.com"));
  const byJobs = z.find((p) => p.url().includes("/web/geek/jobs"));
  const byChat = z.find((p) => p.url().includes("/web/geek/chat"));
  const anyOther = z.find((p) => p !== byJobs && p !== byChat);
  if (prefer === "chat") return byChat || byJobs || anyOther || pages[0] || null;
  return byJobs || byChat || anyOther || pages[0] || null;
}

async function scrollUpSmooth(page, H, maxSteps = 6) {
  for (let i = 0; i < maxSteps; i++) {
    const sy = await page.evaluate(() => window.scrollY || 0).catch(() => 0);
    if (sy <= 80) return;
    const step = Math.min(sy, Math.round(H.rnd(260, 560)));
    await H.humanScroll(page, -step);
    await H.sleep(H.rnd(220, 580));
  }
}

function buildEffectiveExclude(recentActions = [], extraExclude = []) {
  const rec = Array.isArray(recentActions) ? recentActions.slice(-5) : [];
  const ext = Array.isArray(extraExclude) ? extraExclude : [];
  const recSet = new Set(rec);
  const both = new Set([...rec, ...ext]);
  const remainBoth = NATURAL_ACTIONS.filter((a) => !both.has(a));
  if (remainBoth.length > 0) return [...both];
  // Guarantee 5-step non-repetition takes priority over soft extraExclude.
  return [...recSet];
}

async function runPersistentNaturalAction(page, cursor, H, recentActions = [], extraExclude = [], requestedAction = "auto") {
  const rec = Array.isArray(recentActions) ? recentActions.slice(-5) : [];
  const pool = H.createActionPool(5);
  let exclude = buildEffectiveExclude(rec, extraExclude);
  if (requestedAction && requestedAction !== "auto" && NATURAL_ACTIONS.includes(requestedAction)) {
    exclude = NATURAL_ACTIONS.filter((a) => a !== requestedAction);
  }
  const res = await pool.run(page, cursor, { exclude });
  const nextRecent = [...rec, res.action].slice(-5);
  return {
    action: res.action,
    durationMs: res.durationMs,
    recentActions: nextRecent,
  };
}

function decideSearchMode(searchStats = {}, preferType = null) {
  if (preferType === true) return "type";
  if (preferType === false) return "url";
  if (searchStats.lastMode === "url") return "type";
  return Math.random() < 0.65 ? "type" : "url";
}

async function searchViaInput(page, kw, cursor, H) {
  await scrollUpSmooth(page, H);
  const inputHandle = await page.evaluateHandle(() => {
    const vis = (x) => !!(x && x.offsetHeight > 0 && x.offsetWidth > 0);
    const preferred = [
      ...document.querySelectorAll(
        'input[placeholder*="搜索"], input[placeholder*="职位"], input.ipt-search, .search-input input, .search-form input'
      ),
    ].find((x) => vis(x) && (!x.type || x.type === "text" || x.type === "search"));
    if (preferred) return preferred;
    return [...document.querySelectorAll("input")].find(
      (x) => vis(x) && (x.type === "text" || x.type === "search")
    ) || null;
  });
  const el = inputHandle.asElement();
  if (!el) return { ok: false, typing: null };

  await H.humanClick(cursor, el);
  await H.sleep(H.rnd(240, 680));
  await page.keyboard.down("Control");
  await H.humanPress(page, "KeyA");
  await page.keyboard.up("Control");
  await H.sleep(H.rnd(120, 360));
  await H.humanPress(page, "Backspace");
  await H.sleep(H.rnd(240, 650));

  let typing;
  if (kw.length > 4 && Math.random() < 0.45) {
    const cut = Math.floor(kw.length / 2);
    const t1 = await H.humanType(page, kw.slice(0, cut));
    await H.sleep(H.rnd(220, 720));
    const t2 = await H.humanType(page, kw.slice(cut));
    typing = {
      chars: (t1?.chars || 0) + (t2?.chars || 0),
      typos: (t1?.typos || 0) + (t2?.typos || 0),
      durationMs: (t1?.durationMs || 0) + (t2?.durationMs || 0),
    };
  } else {
    typing = await H.humanType(page, kw);
  }
  await H.sleep(H.rnd(350, 1050));

  let submitted = false;
  if (Math.random() < 0.35) {
    const btnHandle = await page.evaluateHandle(() => {
      const vis = (x) => !!(x && x.offsetHeight > 0 && x.offsetWidth > 0);
      return [...document.querySelectorAll(".btn-search, button.search-btn, .search-btn, button[type=submit]")].find(vis) || null;
    });
    const btn = btnHandle.asElement();
    if (btn) {
      await H.humanClick(cursor, btn);
      submitted = true;
    }
  }
  if (!submitted) {
    await H.humanPress(page, "Enter");
  }

  const matched = await page.waitForFunction(
    (k) => decodeURIComponent(location.href).includes(k) &&
      !!document.querySelector(".recommend-result-job .card-area, .job-empty-box, .empty-box"),
    { timeout: 15000 },
    kw,
  ).then(() => true).catch(() => false);
  await H.sleep(H.rnd(1900, 3600));
  if (matched) return { ok: true, typing };
  const urlNow = decodeURIComponent(page.url() || "");
  return { ok: urlNow.includes(kw), typing };
}

async function readCards(page) {
  return page.evaluate(() => {
    const dec = (s) => (s || "").replace(/[\ue031-\ue03a]/g, (c) => String(c.codePointAt(0) - 0xe031));
    const vis = (e) => !!(e && (e.offsetWidth || e.offsetHeight));
    return [...document.querySelectorAll(".recommend-result-job .card-area")].filter(vis).map((c, i) => {
      const a = c.querySelector("a.job-name");
      return {
        i,
        title: a ? a.innerText.trim() : "",
        href: a ? a.href : "",
        salary: dec(c.querySelector(".job-salary")?.innerText || "").trim(),
        tags: [...c.querySelectorAll(".tag-list li")].map((li) => li.innerText.trim()),
        company: (c.querySelector(".boss-name")?.innerText || "").trim(),
        location: (c.querySelector(".company-location")?.innerText || "").trim(),
        seen: c.className.includes("is-seen"),
      };
    });
  });
}

async function readDetailPage(page) {
  return page.evaluate(() => {
    const dec = (s) => (s || "").replace(/[\ue031-\ue03a]/g, (c) => String(c.codePointAt(0) - 0xe031));
    const vis = (e) => !!(e && (e.offsetWidth || e.offsetHeight));
    const txt = (sel) => {
      const e = [...document.querySelectorAll(sel)].find(vis);
      return e ? (e.innerText || "").trim() : "";
    };
    const banner = document.querySelector(".job-banner");
    const metaPart = banner
      ? [...banner.querySelectorAll(".info-primary p, p")].map((p) => (p.innerText || "").trim()).filter(Boolean)
      : [];
    let tags = [];
    for (const line of metaPart) {
      if (/(深圳|广州|北京|上海|杭州|经验|学历|应届|在校|天\/周|个月|元\/天|元\/时|本科|大专|中专|高中|硕士|博士|不限)/.test(line)) {
        tags = line.split(/\s+/).map((x) => x.trim()).filter(Boolean);
        break;
      }
    }
    const bossRaw = dec(txt(".job-boss-info"));
    const bl = bossRaw.split("\n").map((x) => x.trim()).filter(Boolean);
    const bossName = bl[0] || "";
    let bossTitle = "";
    let company = "";
    const bi = bl.indexOf("·");
    if (bi >= 0) {
      bossTitle = bl.slice(bi + 1).join(" ").trim();
      company = (bl[bi - 1] || "").trim();
    }
    if (!company) {
      const sl = dec(txt(".sider-company")).split("\n").map((x) => x.trim()).filter(Boolean);
      company = sl.find((x) => x && !/公司基本信息|查看全部职位/.test(x)) || "";
    }
    const chart = txt(".job-detail-section.job-detail-company");
    const m = chart.match(/公司名称\s*\n?\s*([^\n]+)/);
    const fullCompany = m ? m[1].trim() : "";
    return {
      title: dec(txt("h1")).trim(),
      salary: dec(txt(".job-banner .salary") || txt(".salary")).trim(),
      tags,
      desc: dec(txt(".job-detail-section .job-sec-text") || txt(".job-sec-text")).trim(),
      bossName,
      bossTitle,
      company,
      fullCompany,
      bossRaw,
      address: dec(txt(".location-address") || txt(".job-address-desc")).trim(),
      btnText: (txt(".btn-startchat") || "").trim(),
      url: location.href,
    };
  });
}

async function openJobPage(page, href, cursor, H, opts = {}) {
  const forChat = !!opts.forChat;
  let recentActions = Array.isArray(opts.recentActions) ? opts.recentActions.slice(-5) : [];
  const actionsTaken = [];
  let d = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      await page.goto(href, { waitUntil: "domcontentloaded", timeout: 45000 });
    } catch {}
    await page.waitForFunction(
      () => !!document.querySelector(".job-banner h1, h1") && !!document.querySelector(".job-sec-text, .job-boss-info"),
      { timeout: 15000 },
    ).catch(() => {});
    await H.sleep(H.rnd(1400, 2600));
    await guardPage(page, H);

    if (forChat) {
      const peek = H.rnd(180, 360);
      await H.humanScroll(page, peek);
      await H.pause(450, 1100);
      await H.humanScroll(page, -H.rnd(peek * 0.8, peek * 1.15));
      await H.pause(350, 900);
    } else {
      const scrolls = 1 + Math.floor(Math.random() * 3);
      for (let si = 0; si < scrolls; si++) {
        await H.humanScroll(page, H.rnd(240, 560));
        await H.pause(600, 1750);
      }
      if (Math.random() < 0.42) {
        await H.humanScroll(page, -H.rnd(130, 300));
        await H.pause(400, 1100);
      }
      const act = await runPersistentNaturalAction(
        page, cursor, H, recentActions, ["scroll_read_down", "scroll_peek_back"]
      );
      recentActions = act.recentActions;
      actionsTaken.push(act.action);
    }

    await guardPage(page, H);
    d = await readDetailPage(page);
    if (d && d.title && d.salary && d.btnText) {
      return { detail: d, recentActions, actionsTaken };
    }
    if (attempt === 0) await H.sleep(H.rnd(1500, 2800));
  }
  return {
    detail: d || {
      title: "", salary: "", tags: [], desc: "",
      bossName: "", bossTitle: "", company: "", fullCompany: "",
      address: "", btnText: "", url: page.url(),
    },
    recentActions,
    actionsTaken,
  };
}

async function readGreetPop(page) {
  return page.evaluate(() => {
    const d = document.querySelector(".greet-pop");
    if (!d || !(d.offsetWidth || d.offsetHeight)) return null;
    const t = (d.innerText || "").replace(/\s+/g, " ").trim();
    const m = t.match(/已与\s*(\d+)\s*位BOSS沟通[，,]\s*还剩\s*(\d+)\s*次/);
    return { t, used: m ? +m[1] : null, left: m ? +m[2] : null };
  });
}

async function dismissGreetPop(page, cursor, H) {
  const pop = await readGreetPop(page);
  if (!pop) return null;
  if (pop.left === 0 || /已达上限|已用完|上限|还剩\s*0\s*次/.test(pop.t)) {
    throw new StopError(`quota exhausted: ${pop.t}`, "quota_limit");
  }
  await H.sleep(H.rnd(700, 1500));
  const sel = ".greet-pop .dialog-footer .btn-sure";
  try { await H.humanClick(cursor, sel); } catch {}
  await H.sleep(H.rnd(900, 1700));
  let still = await readGreetPop(page);
  if (still) {
    await H.sleep(H.rnd(400, 800));
    try { await H.humanClick(cursor, sel); } catch {}
    await H.sleep(H.rnd(900, 1700));
    still = await readGreetPop(page);
  }
  return { pop, still: !!still };
}

async function readChat(page) {
  return page.evaluate(() => {
    const vis = (e) => !!(e && (e.offsetWidth || e.offsetHeight));
    const top = document.querySelector(".chat-conversation .top-info-content");
    const topTxt = top ? top.innerText : "";
    const all = [...document.querySelectorAll(".im-list li")].filter(vis);
    const sys = all.filter((e) => /item-system/.test((e.className || "").toString()));
    const msgs = all.filter((e) => !/item-system/.test((e.className || "").toString())).map((e) => ({
      cls: (e.className || "").toString(),
      t: (e.innerText || "").replace(/\s+/g, " ").trim().slice(0, 500),
      mine: /item-myself|myself/i.test((e.className || "").toString()),
    }));
    return { topTxt: topTxt.slice(0, 400), msgs, sysCount: sys.length, msgCount: all.length, url: location.href };
  });
}

async function clickJobPageChat(page, cursor, H) {
  await guardPage(page, H);
  let pop = await readGreetPop(page);
  if (pop) await dismissGreetPop(page, cursor, H);
  const checkBtn = () => page.evaluate(() => {
    const e = [...document.querySelectorAll(".btn-startchat")].find((x) => x.offsetWidth || x.offsetHeight);
    if (!e) return { ok: false };
    const r = e.getBoundingClientRect();
    const at = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
    return { ok: true, hit: at === e || e.contains(at), x: r.x, y: r.y, w: r.width, h: r.height, text: (e.innerText || "").trim() };
  });
  let pre = await checkBtn();
  if (!pre.ok) throw new Error("btn-startchat not found");
  // Hard guard: never click any button that mentions sending resume / attachments.
  if (/简历|附件/.test(pre.text)) {
    throw new StopError(`refusing resume-related button: ${pre.text}`, "resume_guard");
  }
  for (let k = 0; k < 4 && !pre.hit; k++) {
    const dir = pre.y < 80 ? -H.rnd(160, 320) : H.rnd(140, 280);
    await H.humanScroll(page, dir);
    await H.sleep(H.rnd(450, 950));
    pre = await checkBtn();
    if (!pre.ok) throw new Error("btn-startchat disappeared after scroll");
  }
  await H.humanClick(cursor, ".btn-startchat");
  let t0 = Date.now();
  while (Date.now() - t0 < 3400) {
    if (page.url().includes("/web/geek/chat")) break;
    await H.sleep(300);
  }
  if (!page.url().includes("/web/geek/chat")) {
    pop = await readGreetPop(page);
    if (pop) await dismissGreetPop(page, cursor, H);
  }
  t0 = Date.now();
  while (Date.now() - t0 < 12000) {
    if (page.url().includes("/web/geek/chat")) break;
    await H.sleep(400);
  }
  if (!page.url().includes("/web/geek/chat")) return { nav: false, url: page.url() };
  await page.waitForFunction(
    () => !!document.querySelector(".chat-conversation .top-info-content") && !!document.querySelector("#chat-input"),
    { timeout: 12000 },
  ).catch(() => {});
  await H.sleep(H.rnd(1100, 2300));
  return { nav: true, url: page.url(), text: pre.text };
}

async function sendGreetingOnChat(page, cursor, H, text, expected) {
  await guardPage(page, H);
  const chat = await readChat(page);
  const firstLine = (chat.topTxt.split("\n")[0] || "").trim();
  const titleOk = !!expected.title && chat.topTxt.includes(expected.title.slice(0, 8));
  const companyOk = !!expected.company && chat.topTxt.includes(expected.company);
  const bossOk = !!expected.bossName && (
    firstLine === expected.bossName ||
    firstLine.includes(expected.bossName) ||
    expected.bossName.includes(firstLine)
  );
  if (!(titleOk && (companyOk || bossOk))) {
    throw new StopError(
      `chat header mismatch: expected ${expected.company}/${expected.bossName}/${expected.title}, got: ${chat.topTxt.replace(/\n/g, "|")}`,
      "header_mismatch",
    );
  }
  if (chat.msgs.length > 0) {
    return { sent: false, reason: "chat already has messages", msgCount: chat.msgs.length };
  }
  await H.humanClick(cursor, "#chat-input");
  await H.sleep(H.rnd(300, 800));
  const preExisting = await page.evaluate(() => (document.querySelector("#chat-input")?.innerText || "").trim());
  if (preExisting) {
    await page.keyboard.down("Control");
    await H.humanPress(page, "KeyA");
    await page.keyboard.up("Control");
    await H.sleep(H.rnd(110, 300));
    await H.humanPress(page, "Backspace");
    await H.sleep(H.rnd(200, 500));
    const leftover = await page.evaluate(() => (document.querySelector("#chat-input")?.innerText || "").trim());
    if (leftover) {
      await page.evaluate(() => {
        const el = document.querySelector("#chat-input");
        if (el) el.innerText = "";
      });
    }
  }
  const typing = await H.humanType(page, text);
  await H.sleep(H.rnd(400, 1000));
  const typed = await page.evaluate(() => (document.querySelector("#chat-input")?.innerText || "").trim());
  if (typed.replace(/\s/g, "") !== text.replace(/\s/g, "")) {
    throw new Error(`input mismatch: typed=${typed.slice(0, 60)}`);
  }
  const btnSel = "button.btn-v2.btn-sure-v2.btn-send";
  const canClick = await page.evaluate((sel) => {
    const b = document.querySelector(sel);
    if (!b) return false;
    const t = (b.innerText || "").trim();
    if (/简历|附件/.test(t)) return false;
    const r = b.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && !b.className.includes("disabled");
  }, btnSel);
  if (canClick) {
    await H.humanClick(cursor, btnSel);
  } else {
    await H.humanPress(page, "Enter");
    await H.pause(800, 1500);
  }
  await H.sleep(H.rnd(1800, 3000));
  await guardPage(page, H);
  const after = await readChat(page);
  const needle = text.slice(0, 18).replace(/\s/g, "");
  let sentOk = after.msgs.some((m) => m.t.replace(/\s/g, "").includes(needle));
  if (!sentOk && canClick) {
    const still = await page.evaluate(() => (document.querySelector("#chat-input")?.innerText || "").trim());
    if (still) {
      await H.humanPress(page, "Enter");
      await H.sleep(H.rnd(1800, 2800));
    }
    const fin = await readChat(page);
    sentOk = fin.msgs.some((m) => m.t.replace(/\s/g, "").includes(needle));
  }
  return { sent: sentOk, typing, resumeSent: false };
}

async function handleAction(req) {
  const action = String(req.action || "").trim();
  const cdpUrl = req.cdpUrl || DEFAULT_CDP_URL;
  const exitProxy = req.exitProxy || DEFAULT_EXIT_PROXY;
  const humanLayer = await loadHumanLayer(req.humanMjs || "");
  const H = humanLayer.mod;

  // Fail-closed exit gate before EVERY browser action.
  const gate = await checkExitGate(exitProxy, H);
  if (action === "check_gate") {
    const browser = await connectBrowser(cdpUrl, humanLayer);
    try {
      const version = await browser.version();
      const pages = await browser.pages();
      return {
        ok: true,
        gate,
        cdpUrl,
        browser: version,
        pageCount: pages.length,
        humanMjs: humanLayer.humanPath,
        naturalActions: NATURAL_ACTIONS,
        resumeSendingSupported: false,
      };
    } finally {
      try { browser.disconnect(); } catch {}
    }
  }

  const browser = await connectBrowser(cdpUrl, humanLayer);
  try {
    let page = await getJobPage(browser, "jobs");
    if (!page || page.isClosed()) {
      page = await browser.newPage();
      await H.sleep(H.rnd(500, 1200));
    }
    // Activate target tab so CDP Input.dispatchMouseEvent / wheel never hangs on a background tab.
    await page.bringToFront().catch(() => {});
    const cursor = H.getCursor(page);

    if (action === "natural_action") {
      const act = await runPersistentNaturalAction(
        page,
        cursor,
        H,
        req.recentActions || [],
        req.exclude || [],
        req.naturalAction || "auto",
      );
      const flags = await guardPage(page, H);
      return {
        ok: true,
        gate,
        ...act,
        url: page.url(),
        flags,
      };
    }

    if (action === "search_jobs") {
      const kw = String(req.keyword || "").trim();
      if (!kw) throw new Error("keyword is required");
      const cityCode = String(req.cityCode || DEFAULT_CITY_CODE).trim();
      const stats = {
        total: Number(req.searchStats?.total || 0),
        typed: Number(req.searchStats?.typed || 0),
        lastMode: req.searchStats?.lastMode || null,
      };
      let recentActions = Array.isArray(req.recentActions) ? req.recentActions.slice(-5) : [];
      const actionsTaken = [];

      if (req.doPreAction !== false) {
        const pre = await runPersistentNaturalAction(page, cursor, H, recentActions);
        recentActions = pre.recentActions;
        actionsTaken.push(pre.action);
      }

      const mode = decideSearchMode(stats, req.preferType ?? null);
      let usedMode = mode;
      let typing = null;

      if (mode === "type") {
        if (!page.url().includes("/web/geek/jobs")) {
          if (page.url().includes("/job_detail")) {
            try { await page.goBack({ waitUntil: "domcontentloaded", timeout: 20000 }); } catch {}
            await H.sleep(H.rnd(1300, 2500));
          }
          if (!page.url().includes("/web/geek/jobs")) {
            const baseUrl = `https://www.zhipin.com/web/geek/jobs?city=${encodeURIComponent(cityCode)}`;
            try { await page.goto(baseUrl, { waitUntil: "domcontentloaded", timeout: 45000 }); } catch {}
            await page.waitForFunction(() => !!document.querySelector("input"), { timeout: 15000 }).catch(() => {});
            await H.sleep(H.rnd(1600, 3100));
          }
        }
        try {
          const sr = await searchViaInput(page, kw, cursor, H);
          if (sr.ok) {
            typing = sr.typing;
            usedMode = "type";
            stats.total += 1;
            stats.typed += 1;
            stats.lastMode = "type";
          } else {
            usedMode = "url";
          }
        } catch {
          usedMode = "url";
        }
      }

      if (usedMode === "url") {
        const url = `https://www.zhipin.com/web/geek/jobs?city=${encodeURIComponent(cityCode)}&query=${encodeURIComponent(kw)}`;
        try { await page.goto(url, { waitUntil: "domcontentloaded", timeout: 45000 }); } catch {}
        await page.waitForFunction(
          () => !!document.querySelector(".recommend-result-job .card-area, .job-empty-box, .empty-box"),
          { timeout: 18000 },
        ).catch(() => {});
        await H.sleep(H.rnd(2000, 3800));
        stats.total += 1;
        stats.lastMode = "url";
      }

      const flags = await guardPage(page, H);
      const cards = await readCards(page);
      return {
        ok: true,
        gate,
        keyword: kw,
        cityCode,
        searchMode: usedMode,
        typing,
        searchStats: stats,
        recentActions,
        actionsTaken,
        url: page.url(),
        flags,
        cards,
      };
    }

    if (action === "read_job_detail") {
      const href = String(req.href || "").trim();
      if (!href || !/^https:\/\/[^/]*zhipin\.com\//i.test(href)) {
        throw new Error("href must be an https://*.zhipin.com/ URL");
      }
      const res = await openJobPage(page, href, cursor, H, {
        forChat: false,
        recentActions: req.recentActions || [],
      });
      return {
        ok: true,
        gate,
        detail: res.detail,
        recentActions: res.recentActions,
        actionsTaken: res.actionsTaken,
      };
    }

    if (action === "send_greeting") {
      const href = String(req.href || "").trim();
      const text = String(req.greeting || "").trim();
      const expected = req.expected || {};
      if (!href || !/^https:\/\/[^/]*zhipin\.com\//i.test(href)) {
        throw new Error("href must be an https://*.zhipin.com/ URL");
      }
      if (!text) throw new Error("greeting text is required");

      // Double safety gate: NEVER send unless dryRun===false AND confirmRealSend===true AND env BOBO_ALLOW_REAL_GREET==="1".
      const envAllow = process.env.BOBO_ALLOW_REAL_GREET === "1";
      const realSend = req.dryRun === false && req.confirmRealSend === true && envAllow;
      if (!realSend) {
        return {
          ok: true,
          gate,
          dryRun: true,
          sent: false,
          resumeSent: false,
          reason: envAllow
            ? "dry_run mode active (pass dry_run=false and confirm_real_send=true to send)"
            : "real greeting locked (set BOBO_ALLOW_REAL_GREET=1 and confirm_real_send=true to unlock)",
          href,
          greetingPreview: text,
        };
      }

      let recentActions = Array.isArray(req.recentActions) ? req.recentActions.slice(-5) : [];
      const opened = await openJobPage(page, href, cursor, H, { forChat: true, recentActions });
      recentActions = opened.recentActions;
      if (!opened.detail || !opened.detail.btnText) {
        return { ok: false, gate, sent: false, resumeSent: false, reason: "reopen-bad", recentActions };
      }
      const preAct = await runPersistentNaturalAction(
        page, cursor, H, recentActions, ["scroll_read_down", "scroll_peek_back"]
      );
      recentActions = preAct.recentActions;
      await H.sleep(H.rnd(800, 2000));

      let nav = await clickJobPageChat(page, cursor, H);
      if (!nav.nav) {
        await H.sleep(H.rnd(1400, 2600));
        await openJobPage(page, href, cursor, H, { forChat: true, recentActions });
        nav = await clickJobPageChat(page, cursor, H);
      }
      if (!nav.nav) {
        return { ok: false, gate, sent: false, resumeSent: false, reason: "chatnavfail", url: nav.url, recentActions };
      }
      const sentRes = await sendGreetingOnChat(page, cursor, H, text, {
        title: expected.title || opened.detail.title,
        company: expected.company || opened.detail.company,
        bossName: expected.bossName || opened.detail.bossName,
      });
      return {
        ok: true,
        gate,
        dryRun: false,
        sent: !!sentRes.sent,
        resumeSent: false,
        reason: sentRes.reason || (sentRes.sent ? "sent" : "not_sent"),
        typing: sentRes.typing || null,
        recentActions,
        url: page.url(),
      };
    }

    throw new Error(`unknown bridge action: ${action}`);
  } finally {
    try { browser.disconnect(); } catch {}
  }
}

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString("utf8").trim();
}

async function main() {
  let raw = "";
  if (process.argv[2] && process.argv[2] !== "-") {
    raw = process.argv[2];
  } else {
    raw = await readStdin();
  }
  const req = raw ? JSON.parse(raw) : { action: "check_gate" };
  try {
    const out = await handleAction(req);
    process.stdout.write(JSON.stringify(out) + "\n");
  } catch (e) {
    const payload = {
      ok: false,
      stop: e && e.name === "StopError",
      stopKind: e && e.kind ? e.kind : "",
      error: e && e.message ? e.message : String(e),
    };
    process.stdout.write(JSON.stringify(payload) + "\n");
    process.exitCode = e && e.name === "StopError" ? 3 : 1;
  }
}

main().finally(() => {
  process.exit(process.exitCode || 0);
});
