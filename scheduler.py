#!/usr/bin/env python3
"""Randomized daily window scheduler & one-click live acceptance helper.

Zero third-party dependencies. Persists daily 3-window plans and slot execution
state inside agent.db so restarts never re-randomize or duplicate-run a slot,
and rolls over automatically to a fresh random plan on a new Beijing calendar
day. Enforces mutual exclusion against boss-run / boss-loop and fail-closed
domestic exit gate (127.0.0.1:18088) before any browser run.
"""
import json
import os
import random
import time

import browser_job as bj

DEFAULT_NUM_WINDOWS = 3
SLOT_DUR_MIN = 35
SLOT_DUR_MAX = 75
GAP_MIN = 55
GAP_MAX = 135
KW_MIN = 12
KW_MAX = 20
GREET_MIN = 4
GREET_MAX = 9
DEFAULT_WIN_START_HOUR = 9
DEFAULT_WIN_END_HOUR = 21
DEFAULT_SAFETY_CAP = 30  # safety ceiling only, NEVER a fill goal


def _fmt_min(m):
    m = int(m)
    hh = (m // 60) % 24
    mm = m % 60
    return f"{hh:02d}:{mm:02d}"


def _int_env(name, default):
    try:
        return int(os.environ.get(name, str(default)).strip())
    except Exception:
        return default


def _float_env(name, default):
    try:
        return float(os.environ.get(name, str(default)).strip())
    except Exception:
        return default


def ensure_scheduler_tables(con):
    bj.ensure_job_tables(con)
    con.executescript("""
    CREATE TABLE IF NOT EXISTS job_daily_plans(
        day TEXT PRIMARY KEY,
        policy_version TEXT,
        win_start_min INTEGER,
        win_end_min INTEGER,
        num_windows INTEGER,
        safety_cap INTEGER,
        created_ts INTEGER,
        updated_ts INTEGER,
        note TEXT DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS job_plan_slots(
        day TEXT,
        slot_id INTEGER,
        start_min INTEGER,
        end_min INTEGER,
        start_label TEXT,
        end_label TEXT,
        duration_min INTEGER,
        max_greets INTEGER,
        max_keywords INTEGER,
        rest_every INTEGER,
        rest_min INTEGER,
        start_jitter_s INTEGER,
        enabled INTEGER DEFAULT 1,
        status TEXT DEFAULT 'pending',
        started_ts INTEGER,
        finished_ts INTEGER,
        sent INTEGER DEFAULT 0,
        dry_run INTEGER DEFAULT 1,
        stop_reason TEXT DEFAULT '',
        note TEXT DEFAULT '',
        PRIMARY KEY (day, slot_id)
    );
    """)
    con.commit()


def is_scheduler_enabled(con):
    return bool(bj._kv_get(con, "scheduler_enabled", False))


def set_scheduler_enabled(con, enabled):
    flag = bool(enabled)
    bj._kv_set(con, "scheduler_enabled", flag)
    return {"enabled": flag}


def _split_slack(slack, parts, rng):
    """Uniformly split non-negative integer slack across `parts` buckets."""
    if parts <= 0:
        return []
    if slack <= 0:
        return [0] * parts
    cuts = sorted(rng.randint(0, slack) for _ in range(parts - 1))
    out = []
    prev = 0
    for c in cuts:
        out.append(c - prev)
        prev = c
    out.append(slack - prev)
    return out


def build_daily_windows(
    now_min=None,
    num_windows=DEFAULT_NUM_WINDOWS,
    win_start_hour=None,
    win_end_hour=None,
    rng=None,
    skip_prob=None,
    slot_dur_range=(SLOT_DUR_MIN, SLOT_DUR_MAX),
    gap_range=(GAP_MIN, GAP_MAX),
    kw_range=(KW_MIN, KW_MAX),
    greet_range=(GREET_MIN, GREET_MAX),
):
    """Generate randomized non-overlapping windows inside Beijing [start, end].

    Uses SystemRandom by default so day-to-day start times, durations (35-75m),
    inter-window rest gaps (>=55m), keyword caps (12-20), intra-segment rest
    cadence, and start jitter have no predictable pattern.
    """
    if rng is None:
        rng = random.SystemRandom()
    start_h = DEFAULT_WIN_START_HOUR if win_start_hour is None else int(win_start_hour)
    end_h = DEFAULT_WIN_END_HOUR if win_end_hour is None else int(win_end_hour)
    win_start_min = max(0, min(1439, start_h * 60))
    win_end_min = max(win_start_min, min(1440, end_h * 60))
    start_base = win_start_min if now_min is None else max(win_start_min, int(now_min))
    avail = win_end_min - start_base

    d_lo, d_hi = int(slot_dur_range[0]), int(slot_dur_range[1])
    g_lo, g_hi = int(gap_range[0]), int(gap_range[1])
    k_lo, k_hi = int(kw_range[0]), int(kw_range[1])
    gr_lo, gr_hi = int(greet_range[0]), int(greet_range[1])
    if skip_prob is None:
        skip_prob = _float_env("BOSS_RANDOM_SKIP_PROB", 0.0)
    skip_prob = max(0.0, min(0.9, float(skip_prob)))

    target_n = max(1, min(6, int(num_windows)))
    if avail < d_lo:
        return []

    chosen = None
    for n in range(target_n, 0, -1):
        min_needed = n * d_lo + (n - 1) * g_lo
        if avail < min_needed:
            continue
        # Try random draws first; fall back to bounded slack allocation.
        for _ in range(12):
            durs = [rng.randint(d_lo, d_hi) for _ in range(n)]
            gaps = [rng.randint(g_lo, g_hi) for _ in range(n - 1)]
            total = sum(durs) + sum(gaps)
            if total <= avail:
                chosen = (n, durs, gaps, avail - total)
                break
        if chosen is not None:
            break
        # Guaranteed feasible draw inside remaining budget.
        rem = avail - min_needed
        extra_durs = [0] * n
        for i in range(n):
            cap = min(d_hi - d_lo, rem)
            add = rng.randint(0, cap) if cap > 0 else 0
            extra_durs[i] = add
            rem -= add
        durs = [d_lo + extra_durs[i] for i in range(n)]
        extra_gaps = [0] * (n - 1)
        for i in range(n - 1):
            cap = min(g_hi - g_lo, rem)
            add = rng.randint(0, cap) if cap > 0 else 0
            extra_gaps[i] = add
            rem -= add
        gaps = [g_lo + extra_gaps[i] for i in range(n - 1)]
        chosen = (n, durs, gaps, rem)
        break

    if chosen is None:
        return []

    n, durs, gaps, slack = chosen
    # Distribute slack randomly across lead time, every inter-slot rest, and tail.
    extra = _split_slack(slack, n + 1, rng)
    cursor = start_base + extra[0]
    slots = []
    for i in range(n):
        s = cursor
        e = s + durs[i]
        enabled = False if (skip_prob > 0.0 and rng.random() < skip_prob) else True
        slots.append({
            "slot_id": i + 1,
            "start_min": s,
            "end_min": e,
            "start_label": _fmt_min(s),
            "end_label": _fmt_min(e),
            "duration_min": durs[i],
            "max_greets": rng.randint(gr_lo, gr_hi),
            "max_keywords": rng.randint(k_lo, k_hi),
            "rest_every": rng.randint(3, 6),
            "rest_min": rng.randint(3, 9),
            "start_jitter_s": rng.randint(0, 180),
            "enabled": enabled,
            "status": "pending",
            "sent": 0,
            "dry_run": True,
            "stop_reason": "",
            "note": "",
        })
        if i < n - 1:
            cursor = e + gaps[i] + extra[i + 1]
    if skip_prob > 0.0 and slots and not any(sl["enabled"] for sl in slots):
        slots[rng.randrange(len(slots))]["enabled"] = True
    return slots


def _load_plan(con, day):
    ensure_scheduler_tables(con)
    row = con.execute(
        "SELECT day, policy_version, win_start_min, win_end_min, num_windows, "
        "safety_cap, created_ts, updated_ts, note FROM job_daily_plans WHERE day=?",
        (day,),
    ).fetchone()
    if not row:
        return None
    srows = con.execute(
        "SELECT slot_id, start_min, end_min, start_label, end_label, duration_min, "
        "max_greets, max_keywords, rest_every, rest_min, start_jitter_s, enabled, "
        "status, started_ts, finished_ts, sent, dry_run, stop_reason, note "
        "FROM job_plan_slots WHERE day=? ORDER BY slot_id",
        (day,),
    ).fetchall()
    slots = []
    for sr in srows:
        slots.append({
            "slot_id": sr[0],
            "start_min": sr[1],
            "end_min": sr[2],
            "start_label": sr[3],
            "end_label": sr[4],
            "duration_min": sr[5],
            "max_greets": sr[6],
            "max_keywords": sr[7],
            "rest_every": sr[8],
            "rest_min": sr[9],
            "start_jitter_s": sr[10],
            "enabled": bool(sr[11]),
            "status": sr[12],
            "started_ts": sr[13],
            "finished_ts": sr[14],
            "sent": int(sr[15] or 0),
            "dry_run": bool(sr[16]),
            "stop_reason": sr[17] or "",
            "note": sr[18] or "",
        })
    return {
        "day": row[0],
        "policy_version": row[1],
        "win_start_min": row[2],
        "win_end_min": row[3],
        "win_start": _fmt_min(row[2]),
        "win_end": _fmt_min(row[3]),
        "num_windows": row[4],
        "safety_cap": row[5],
        "safety_cap_is_not_target": True,
        "created_ts": row[6],
        "updated_ts": row[7],
        "note": row[8] or "",
        "slots": slots,
    }


def get_or_create_daily_plan(
    con,
    day=None,
    now_min=None,
    num_windows=DEFAULT_NUM_WINDOWS,
    win_start_hour=None,
    win_end_hour=None,
    safety_cap=None,
    force=False,
    rng=None,
    skip_prob=None,
):
    """Load existing plan for `day` (anti-replan on restart) or create a new one.

    Cross-day calls automatically generate a fresh randomized plan keyed by the
    new Beijing YYYY-MM-DD date.
    """
    ensure_scheduler_tables(con)
    bj_now = bj.bj_now()
    cur_day = (day or bj_now["day"]).strip()
    if not force:
        existing = _load_plan(con, cur_day)
        if existing is not None:
            existing["created"] = False
            return existing

    # When planning for a future day, always use full window starting at win_start_hour.
    eff_now_min = now_min
    if eff_now_min is None and cur_day == bj_now["day"]:
        eff_now_min = bj_now["mins"]
        # If past today's window start and less than 35 min remain, plan will cleanly be empty.
    start_h = DEFAULT_WIN_START_HOUR if win_start_hour is None else int(win_start_hour)
    end_h = DEFAULT_WIN_END_HOUR if win_end_hour is None else int(win_end_hour)
    if win_start_hour is None:
        start_h = _int_env("BOSS_WINDOW_START", DEFAULT_WIN_START_HOUR)
    if win_end_hour is None:
        end_h = _int_env("BOSS_WINDOW_END", DEFAULT_WIN_END_HOUR)
    cap = _int_env("BOSS_SAFETY_CAP", DEFAULT_SAFETY_CAP) if safety_cap is None else int(safety_cap)
    cap = max(0, cap)

    slots = build_daily_windows(
        now_min=eff_now_min,
        num_windows=num_windows,
        win_start_hour=start_h,
        win_end_hour=end_h,
        rng=rng,
        skip_prob=skip_prob,
    )
    now_ts = int(time.time())
    note = "safety_cap is a ceiling only, never a fill goal"

    if force:
        con.execute("DELETE FROM job_plan_slots WHERE day=?", (cur_day,))
        con.execute(
            "INSERT OR REPLACE INTO job_daily_plans"
            "(day, policy_version, win_start_min, win_end_min, num_windows, safety_cap, created_ts, updated_ts, note) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (cur_day, bj.POLICY_VERSION, start_h * 60, end_h * 60, len(slots), cap, now_ts, now_ts, note),
        )
        inserted = True
    else:
        cur = con.execute(
            "INSERT OR IGNORE INTO job_daily_plans"
            "(day, policy_version, win_start_min, win_end_min, num_windows, safety_cap, created_ts, updated_ts, note) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (cur_day, bj.POLICY_VERSION, start_h * 60, end_h * 60, len(slots), cap, now_ts, now_ts, note),
        )
        inserted = cur.rowcount == 1

    if inserted:
        for sl in slots:
            con.execute(
                "INSERT INTO job_plan_slots("
                "day, slot_id, start_min, end_min, start_label, end_label, duration_min, "
                "max_greets, max_keywords, rest_every, rest_min, start_jitter_s, enabled, status, sent, dry_run, stop_reason, note"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,'pending',0,1,'','')",
                (cur_day, sl["slot_id"], sl["start_min"], sl["end_min"],
                 sl["start_label"], sl["end_label"], sl["duration_min"],
                 sl["max_greets"], sl["max_keywords"], sl["rest_every"],
                 sl["rest_min"], sl["start_jitter_s"], 1 if sl["enabled"] else 0),
            )
        con.commit()

    plan = _load_plan(con, cur_day)
    plan["created"] = inserted
    return plan


def claim_slot(con, day, slot_id, now_ts=None):
    """Atomically transition a pending enabled slot to running (prevents double-run)."""
    ensure_scheduler_tables(con)
    ts = int(time.time()) if now_ts is None else int(now_ts)
    cur = con.execute(
        "UPDATE job_plan_slots SET status='running', started_ts=? "
        "WHERE day=? AND slot_id=? AND status='pending' AND enabled=1",
        (ts, day, int(slot_id)),
    )
    con.commit()
    return cur.rowcount == 1


def finish_slot(con, day, slot_id, status, sent=0, dry_run=True, stop_reason="", note=""):
    ensure_scheduler_tables(con)
    ts = int(time.time())
    con.execute(
        "UPDATE job_plan_slots SET status=?, finished_ts=?, sent=?, dry_run=?, stop_reason=?, note=? "
        "WHERE day=? AND slot_id=?",
        (status, ts, int(sent or 0), 1 if dry_run else 0,
         str(stop_reason or "")[:300], str(note or "")[:500], day, int(slot_id)),
    )
    con.commit()


def mark_slot_skipped(con, day, slot_id, stop_reason, note=""):
    """Mark a pending slot skipped without clobbering already done/running slots."""
    ensure_scheduler_tables(con)
    ts = int(time.time())
    cur = con.execute(
        "UPDATE job_plan_slots SET status='skipped', finished_ts=?, stop_reason=?, note=? "
        "WHERE day=? AND slot_id=? AND status='pending'",
        (ts, str(stop_reason or "")[:300], str(note or "")[:500], day, int(slot_id)),
    )
    con.commit()
    return cur.rowcount == 1


def set_slot_enabled(con, day, slot_id, enabled):
    ensure_scheduler_tables(con)
    cur = con.execute(
        "UPDATE job_plan_slots SET enabled=? WHERE day=? AND slot_id=? AND status='pending'",
        (1 if enabled else 0, day, int(slot_id)),
    )
    con.commit()
    if cur.rowcount == 0:
        return {"ok": False, "error": f"slot {slot_id} on {day} not found or not pending"}
    return {"ok": True, "day": day, "slot_id": int(slot_id), "enabled": bool(enabled)}


def get_scheduler_status(con, day=None, include_probes=False, ensure_plan=True):
    ensure_scheduler_tables(con)
    cur_day = (day or bj.bj_now()["day"]).strip()
    plan = get_or_create_daily_plan(con, day=cur_day) if ensure_plan else _load_plan(con, cur_day)
    today_greeted = con.execute(
        "SELECT COUNT(*) FROM job_greetings WHERE day=? AND dry_run=0",
        (cur_day,),
    ).fetchone()[0]
    slots = (plan or {}).get("slots") or []
    counts = {"pending": 0, "running": 0, "done": 0, "skipped": 0, "missed": 0}
    for sl in slots:
        st = sl.get("status") or "pending"
        counts[st] = counts.get(st, 0) + 1

    res = {
        "ok": True,
        "day": cur_day,
        "enabled": is_scheduler_enabled(con),
        "policy_version": (plan or {}).get("policy_version", bj.POLICY_VERSION),
        "win_start": (plan or {}).get("win_start", _fmt_min(_int_env("BOSS_WINDOW_START", DEFAULT_WIN_START_HOUR) * 60)),
        "win_end": (plan or {}).get("win_end", _fmt_min(_int_env("BOSS_WINDOW_END", DEFAULT_WIN_END_HOUR) * 60)),
        "safety_cap": (plan or {}).get("safety_cap", _int_env("BOSS_SAFETY_CAP", DEFAULT_SAFETY_CAP)),
        "safety_cap_is_not_target": True,
        "today_greeted": int(today_greeted),
        "slot_count": len(slots),
        "pending_count": counts["pending"],
        "running_count": counts["running"],
        "done_count": counts["done"],
        "skipped_count": counts["skipped"],
        "missed_count": counts["missed"],
        "slots": slots,
        "allow_real_greet": os.environ.get("BOBO_ALLOW_REAL_GREET") == "1",
        "never_send_resume": bj.NEVER_SEND_RESUME,
    }
    if include_probes:
        res["boss_busy"] = bj.check_boss_run_busy()
        res["exit_gate"] = bj.check_exit_gate()
        res["cdp"] = bj.check_cdp_endpoint()
    return res


def run_slot(
    con,
    day=None,
    slot_id=None,
    dry_run=True,
    confirm_real_send=False,
    wait_sec=0,
    ignore_window=None,
    require_enabled=False,
    skip_missed=True,
    now_min=None,
    facts_file=None,
    style_file=None,
    keyword_file=None,
    cancel_event=None,
    pipeline_fn=None,
):
    """Execute one slot of today's persisted plan with full mutex & gate guards."""
    ensure_scheduler_tables(con)
    bj_now = bj.bj_now()
    cur_day = (day or bj_now["day"]).strip()
    cur_min = bj_now["mins"] if now_min is None else int(now_min)
    plan = get_or_create_daily_plan(con, day=cur_day)

    if require_enabled and not is_scheduler_enabled(con):
        return {"ok": True, "skipped": True, "reason": "scheduler_disabled", "day": cur_day}

    slots = plan["slots"]
    if not slots:
        return {"ok": True, "skipped": True, "reason": "no_slots_for_day", "day": cur_day}

    target = None
    if slot_id is not None:
        sid = int(slot_id)
        target = next((s for s in slots if s["slot_id"] == sid), None)
        if target is None:
            return {"ok": False, "error": f"slot {sid} not found on {cur_day}"}
    else:
        for s in slots:
            if s["status"] != "pending":
                continue
            if not s["enabled"]:
                mark_slot_skipped(con, cur_day, s["slot_id"], "slot_disabled")
                continue
            if skip_missed and cur_day == bj_now["day"] and cur_min >= s["end_min"]:
                mark_slot_skipped(con, cur_day, s["slot_id"], "slot_missed")
                continue
            target = s
            break
    if target is None:
        return {"ok": True, "skipped": True, "reason": "no_pending_slot", "day": cur_day}
    if target["status"] != "pending":
        return {"ok": True, "skipped": True, "reason": f"slot_already_{target['status']}",
                "day": cur_day, "slot_id": target["slot_id"]}
    if not target["enabled"]:
        mark_slot_skipped(con, cur_day, target["slot_id"], "slot_disabled")
        return {"ok": True, "skipped": True, "reason": "slot_disabled",
                "day": cur_day, "slot_id": target["slot_id"]}

    sid = target["slot_id"]
    env_allow = os.environ.get("BOBO_ALLOW_REAL_GREET") == "1"
    eff_dry_run = (dry_run is not False) or not (confirm_real_send is True and env_allow)

    # Safety ceiling check (never a fill target).
    today_greeted = con.execute(
        "SELECT COUNT(*) FROM job_greetings WHERE day=? AND dry_run=0",
        (cur_day,),
    ).fetchone()[0]
    cap = int(plan["safety_cap"] or 0)
    if cap > 0 and today_greeted >= cap:
        mark_slot_skipped(con, cur_day, sid, "safety_cap_reached",
                          note=f"greeted={today_greeted}/{cap}")
        return {"ok": True, "skipped": True, "reason": "safety_cap_reached",
                "day": cur_day, "slot_id": sid, "today_greeted": today_greeted, "safety_cap": cap}

    # Mutual exclusion against legacy boss-run / boss-loop BEFORE claiming or touching browser.
    busy = bj.wait_for_browser_free(max_wait_sec=max(0, int(wait_sec or 0)))
    if busy["busy"]:
        mark_slot_skipped(con, cur_day, sid, "skipped_boss_busy",
                          note=json.dumps(busy.get("pids") or busy.get("locks") or [], ensure_ascii=False))
        return {
            "ok": False,
            "skipped": True,
            "blocked": "boss_run_active",
            "day": cur_day,
            "slot_id": sid,
            "boss_busy": busy,
            "error": "boss-run/boss-loop is actively using the browser; slot skipped without concurrency",
        }

    # Fail-closed domestic exit gate (127.0.0.1:18088).
    gate = bj.check_exit_gate()
    if not gate["ok"]:
        mark_slot_skipped(con, cur_day, sid, "skipped_exit_gate_failed",
                          note=f"code={gate.get('code')} proxy={gate.get('proxy')}")
        return {
            "ok": False,
            "skipped": True,
            "blocked": "exit_gate_failed",
            "day": cur_day,
            "slot_id": sid,
            "gate": gate,
            "error": f"exit gate failed (code={gate.get('code')} via {gate.get('proxy')}); slot skipped",
        }

    if not claim_slot(con, cur_day, sid):
        return {"ok": True, "skipped": True, "reason": "slot_claim_conflict",
                "day": cur_day, "slot_id": sid}

    pipe = pipeline_fn or bj.make_browser_tools(con, cancel_event=cancel_event)["job_pipeline_run"]
    eff_ignore_window = eff_dry_run if ignore_window is None else bool(ignore_window)
    try:
        res = pipe({
            "max_keywords": target["max_keywords"],
            "max_greets": target["max_greets"],
            "max_minutes": target["duration_min"],
            "dry_run": eff_dry_run,
            "confirm_real_send": confirm_real_send,
            "ignore_window": eff_ignore_window,
            "facts_file": facts_file,
            "style_file": style_file,
            "keyword_file": keyword_file,
        })
        sent = int(res.get("greeted_count", 0) or 0)
        stop_reason = str(res.get("stop_reason") or ("completed" if res.get("ok") else "failed"))
        final_status = "done" if res.get("ok") else "skipped"
        finish_slot(
            con, cur_day, sid, final_status,
            sent=sent, dry_run=bool(res.get("dry_run", eff_dry_run)),
            stop_reason=stop_reason,
            note=f"kws={res.get('kws_checked', 0)} details={res.get('details_read', 0)} passed={res.get('passed_count', 0)}",
        )
        return {
            "ok": bool(res.get("ok")),
            "day": cur_day,
            "slot_id": sid,
            "status": final_status,
            "dry_run": bool(res.get("dry_run", eff_dry_run)),
            "sent": sent,
            "never_send_resume": bj.NEVER_SEND_RESUME,
            "stop_reason": stop_reason,
            "pipeline": res,
        }
    except Exception as e:
        err = bj.agent.redact_text(str(e))
        finish_slot(con, cur_day, sid, "skipped", sent=0, dry_run=eff_dry_run,
                    stop_reason=f"error: {err[:120]}")
        return {"ok": False, "day": cur_day, "slot_id": sid, "status": "skipped", "error": err}


def accept_live(
    con,
    max_greets=2,
    live=False,
    browse=False,
    wait_sec=0,
    keywords=None,
    facts_file=None,
    style_file=None,
    keyword_file=None,
    rng=None,
    cancel_event=None,
    pipeline_fn=None,
):
    """One-click small-volume live acceptance (default dry-run, never sends resume).

    When `live=False` (default): runs read-only preflight probes (exit gate 18088,
    boss-run/boss-loop exclusivity, CDP 9223), double-lock checks, and randomized
    mini-segment planning WITHOUT opening browser pages or sending messages.
    Pass `browse=True` to do a browse-only dry-run pipeline when boss is idle.
    Real sending requires BOTH `live=True` AND `BOBO_ALLOW_REAL_GREET=1`.
    """
    ensure_scheduler_tables(con)
    if rng is None:
        rng = random.SystemRandom()
    cap_greets = max(1, min(2, int(max_greets or 2)))
    env_allow = os.environ.get("BOBO_ALLOW_REAL_GREET") == "1"
    effective_live = bool(live) and env_allow
    effective_dry_run = not effective_live
    now_bj = bj.bj_now()

    busy = bj.wait_for_browser_free(max_wait_sec=max(0, int(wait_sec or 0))) if live else bj.check_boss_run_busy()
    gate = bj.check_exit_gate()
    cdp = bj.check_cdp_endpoint()

    mini_seg = {
        "max_greets": cap_greets,
        "max_keywords": rng.randint(2, 5),
        "max_details": rng.randint(4, 8),
        "max_minutes": rng.randint(8, 15),
        "min_score": float(os.environ.get("BOSS_MIN_SCORE", "1.0")),
        "keywords_override": list(keywords) if keywords else None,
    }
    locks = {
        "live_flag": bool(live),
        "env_allow_real_greet": env_allow,
        "effective_dry_run": effective_dry_run,
        "never_send_resume": bj.NEVER_SEND_RESUME,
        "exit_proxy": gate.get("proxy"),
        "cdp_url": cdp.get("cdp_url"),
    }
    preflight = {"boss_busy": busy, "exit_gate": gate, "cdp": cdp}

    report = {
        "ok": False,
        "mode": "live" if effective_live else "dry_run",
        "day": now_bj["day"],
        "timestamp": now_bj["s"] + " +08",
        "policy_version": bj.POLICY_VERSION,
        "locks": locks,
        "preflight": preflight,
        "segment": mini_seg,
        "never_send_resume": bj.NEVER_SEND_RESUME,
        "jobs": [],
        "sent_count": 0,
        "dry_run_note": "",
        "blocked": "",
    }

    if busy["busy"] and (effective_live or browse):
        report["blocked"] = "boss_run_active"
        report["error"] = "boss-run/boss-loop is actively running; refusing concurrent browser access"
        bj._kv_set(con, "last_accept_report", report)
        return report

    if not gate["ok"] and (effective_live or browse):
        report["blocked"] = "exit_gate_failed"
        report["error"] = f"domestic exit gate failed (code={gate.get('code')}); fail-closed abort"
        bj._kv_set(con, "last_accept_report", report)
        return report

    if effective_live and not cdp["ok"]:
        report["blocked"] = "cdp_unreachable"
        report["error"] = f"CDP endpoint unreachable: {cdp.get('error', '')}"
        bj._kv_set(con, "last_accept_report", report)
        return report

    if not effective_live and not browse:
        if live and not env_allow:
            report["dry_run_note"] = (
                "--live requested but BOBO_ALLOW_REAL_GREET!=1; kept locked in dry_run mode "
                "(read-only preflight only, no browser opened, no greeting sent)"
            )
        else:
            report["dry_run_note"] = (
                "default dry_run mode: read-only preflight & mini-segment plan complete; "
                "no browser opened, no greeting sent, no resume sent"
            )
        report["ok"] = bool(gate["ok"] and not busy["busy"])
        if busy["busy"]:
            report["blocked"] = "boss_run_active"
        elif not gate["ok"]:
            report["blocked"] = "exit_gate_failed"
        bj._kv_set(con, "last_accept_report", report)
        return report

    pipe = pipeline_fn or bj.make_browser_tools(con, cancel_event=cancel_event)["job_pipeline_run"]
    pipe_args = {
        "max_keywords": mini_seg["max_keywords"],
        "max_details": mini_seg["max_details"],
        "max_greets": cap_greets,
        "max_minutes": mini_seg["max_minutes"],
        "min_score": mini_seg["min_score"],
        "generate_greetings": True,
        "dry_run": effective_dry_run,
        "confirm_real_send": effective_live,
        "ignore_window": True,
        "facts_file": facts_file,
        "style_file": style_file,
        "keyword_file": keyword_file,
    }
    if keywords:
        pipe_args["keywords"] = list(keywords)
    res = pipe(pipe_args)

    jobs_out = []
    for item in (res.get("passed_jobs") or []):
        gr = item.get("greeting_gen") or {}
        sr = item.get("send_result") or {}
        jobs_out.append({
            "title": item.get("title", ""),
            "company": item.get("company", ""),
            "bossName": item.get("bossName", ""),
            "salary": item.get("salary", ""),
            "href": item.get("href", ""),
            "score": item.get("score"),
            "matchedDirs": item.get("matchedDirs", []),
            "greeting_ok": bool(gr.get("ok")),
            "greeting": gr.get("text", ""),
            "greeting_len": gr.get("length", len(gr.get("text", ""))),
            "greeting_tries": gr.get("tries", 0),
            "greeting_error": gr.get("error", ""),
            "send_receipt": {
                "ok": sr.get("ok"),
                "dry_run": sr.get("dry_run", effective_dry_run),
                "sent": bool(sr.get("sent")),
                "resume_sent": False,
                "reason": sr.get("reason", ""),
                "url": sr.get("url", ""),
            },
        })

    report["ok"] = bool(res.get("ok"))
    report["stop_reason"] = res.get("stop_reason", "")
    report["sent_count"] = int(res.get("greeted_count", 0) or 0)
    report["kws_checked"] = int(res.get("kws_checked", 0) or 0)
    report["cards_seen"] = int(res.get("cards_seen", 0) or 0)
    report["details_read"] = int(res.get("details_read", 0) or 0)
    report["jobs"] = jobs_out
    bj._kv_set(con, "last_accept_report", report)
    return report


def make_scheduler_tools(con, cancel_event=None):
    ensure_scheduler_tables(con)

    def job_schedule_plan(a):
        return get_or_create_daily_plan(
            con,
            day=a.get("day"),
            num_windows=int(a.get("num_windows") or DEFAULT_NUM_WINDOWS),
            force=bool(a.get("force", False)),
        )

    def job_schedule_status(a):
        return get_scheduler_status(
            con,
            day=a.get("day"),
            include_probes=bool(a.get("include_probes", True)),
            ensure_plan=bool(a.get("ensure_plan", True)),
        )

    def job_schedule_control(a):
        out = {}
        if "enabled" in a and a["enabled"] is not None:
            out.update(set_scheduler_enabled(con, bool(a["enabled"])))
        if a.get("slot_id") is not None:
            cur_day = (a.get("day") or bj.bj_now()["day"]).strip()
            if a.get("skip"):
                ok = mark_slot_skipped(con, cur_day, int(a["slot_id"]),
                                       str(a.get("reason") or "manual_skip"))
                out["slot"] = {"ok": ok, "day": cur_day, "slot_id": int(a["slot_id"]), "status": "skipped"}
            elif "slot_enabled" in a:
                out["slot"] = set_slot_enabled(con, cur_day, int(a["slot_id"]), bool(a["slot_enabled"]))
        if not out:
            out = {"enabled": is_scheduler_enabled(con)}
        return {"ok": True, **out}

    def job_schedule_run_slot(a):
        dry_run = a.get("dry_run", True) is not False
        confirm_real = a.get("confirm_real_send") is True
        return run_slot(
            con,
            day=a.get("day"),
            slot_id=a.get("slot_id"),
            dry_run=dry_run,
            confirm_real_send=confirm_real,
            wait_sec=int(a.get("wait_sec", 0) or 0),
            cancel_event=cancel_event,
        )

    def job_accept_live(a):
        live = bool(a.get("live", False)) and (a.get("confirm_real_send") is True)
        return accept_live(
            con,
            max_greets=int(a.get("max_greets", 2) or 2),
            live=live,
            browse=bool(a.get("browse", False)),
            wait_sec=int(a.get("wait_sec", 0) or 0),
            keywords=a.get("keywords") if isinstance(a.get("keywords"), list) else None,
            facts_file=a.get("facts_file"),
            style_file=a.get("style_file"),
            keyword_file=a.get("keyword_file"),
            cancel_event=cancel_event,
        )

    return {
        "job_schedule_plan": job_schedule_plan,
        "job_schedule_status": job_schedule_status,
        "job_schedule_control": job_schedule_control,
        "job_schedule_run_slot": job_schedule_run_slot,
        "job_accept_live": job_accept_live,
    }


SCHEDULER_TOOL_SPECS = [
    (
        "job_schedule_plan",
        "Get or create today's randomized 3-window daily job-hunting plan (35-75m windows, random rest, 12-20 keywords, safety cap is not a goal). Persisted in agent.db; auto-rolls over on a new day.",
        {
            "day": {"type": "string"},
            "num_windows": {"type": "integer"},
            "force": {"type": "boolean"},
        },
        [],
    ),
    (
        "job_schedule_status",
        "Show today's randomized 3-window schedule status (windows, enabled switch, pending/running/done/skipped slots, greeted count, optional exit gate/CDP/boss-loop probes).",
        {
            "day": {"type": "string"},
            "include_probes": {"type": "boolean"},
            "ensure_plan": {"type": "boolean"},
        },
        [],
    ),
    (
        "job_schedule_control",
        "Enable/disable the randomized daily scheduler switch, or pause/skip a pending slot for today.",
        {
            "enabled": {"type": "boolean"},
            "day": {"type": "string"},
            "slot_id": {"type": "integer"},
            "slot_enabled": {"type": "boolean"},
            "skip": {"type": "boolean"},
            "reason": {"type": "string"},
        },
        [],
    ),
    (
        "job_schedule_run_slot",
        "Run one pending slot from today's persisted plan with boss-run/boss-loop mutual exclusion and 18088 exit gate fail-closed. Defaults to dry_run=true; real send still requires BOBO_ALLOW_REAL_GREET=1 and confirm_real_send=true.",
        {
            "day": {"type": "string"},
            "slot_id": {"type": "integer"},
            "dry_run": {"type": "boolean"},
            "confirm_real_send": {"type": "boolean"},
            "wait_sec": {"type": "integer"},
        },
        [],
    ),
    (
        "job_accept_live",
        "One-click small-volume live acceptance (1-2 quality jobs, never sends resume). Defaults to dry_run=true (preflight probes & mini-segment only); real send requires live=true, confirm_real_send=true, and BOBO_ALLOW_REAL_GREET=1.",
        {
            "max_greets": {"type": "integer"},
            "live": {"type": "boolean"},
            "confirm_real_send": {"type": "boolean"},
            "browse": {"type": "boolean"},
            "wait_sec": {"type": "integer"},
            "keywords": {"type": "array", "items": {"type": "string"}},
            "facts_file": {"type": "string"},
            "style_file": {"type": "string"},
        },
        [],
    ),
]


GREET_TEST_JDS = [
    {
        "direction": "AI评测",
        "source": "constructed realistic Shenzhen JD (based on prev-report target direction)",
        "title": "AI评测实习生",
        "company": "星辰智能科技",
        "salary": "200-250元/天",
        "tags": ["深圳", "经验不限", "大专"],
        "address": "深圳南山区科技园",
        "bossName": "陈女士",
        "bossTitle": "产品负责人",
        "desc": "负责大模型问答与智能体流程的效果评估、评测集构建、badcase归纳和提示词调优，协助推进自动化评测脚本验证与回归分析，欢迎对AI应用有实操经验的同学。",
    },
    {
        "direction": "AI产品助理/应用运营",
        "source": "constructed realistic Shenzhen JD (based on prev-report target direction)",
        "title": "AI产品助理",
        "company": "云帆数字科技",
        "salary": "6-9K",
        "tags": ["深圳", "应届生", "大专"],
        "address": "深圳福田区车公庙",
        "bossName": "林先生",
        "bossTitle": "AI产品经理",
        "desc": "协助推进企业内部AI工具与智能体应用落地，参与需求整理、原型沟通、功能测试和知识库搭建，跟进用户反馈并推动AI工作流持续迭代，需要熟悉大模型应用工具。",
    },
    {
        "direction": "自动化运营/工作流",
        "source": "constructed realistic Shenzhen JD (based on prev-report target direction)",
        "title": "自动化运营专员",
        "company": "智汇效率科技",
        "salary": "7-10K",
        "tags": ["深圳", "经验不限", "大专"],
        "address": "深圳宝安区新安",
        "bossName": "周女士",
        "bossTitle": "运营负责人",
        "desc": "负责梳理业务重复流程并使用Dify、Coze、n8n等低代码工具搭建自动化工作流，对接API与飞书多维表格，验证流程稳定性并配合业务团队交付提效工具。",
    },
]
