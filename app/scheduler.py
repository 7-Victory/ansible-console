"""예약 실행: 다음 실행 시각 계산(한 번/간격/매일/매주/매월/cron), 10초마다 도는 스케줄러"""
from __future__ import annotations

import asyncio
import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import HTTPException

from .config import log
from .db import db, iso_utc
from .runner import RunRequest, start_run
from .security import sched_fernet


# 스케줄러가 10초마다 부르는 함수들 (현재 시각을 받는 async 함수). 다른 모듈이 등록함
TICK_HOOKS: list = []


KINDS = ("once", "interval", "daily", "weekly", "monthly", "cron")


MISSED_GRACE = timedelta(minutes=10)   # 서버가 꺼져 있던 동안 지난 예약은 이 시간 안이면 늦게라도 실행


def get_tz(name: str) -> ZoneInfo:
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise HTTPException(400, f"알 수 없는 시간대입니다: {name}")


def parse_hhmm(v: Any) -> tuple[int, int]:
    m = re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)", str(v or ""))
    if not m:
        raise HTTPException(400, "시각은 00:00 ~ 23:59 형식으로 입력하세요.")
    return int(m[1]), int(m[2])


def parse_cron(expr: str):
    parts = str(expr).split()
    if len(parts) != 5:
        raise HTTPException(400, "cron 식은 '분 시 일 월 요일' 다섯 칸이어야 합니다. 예: 0 3 * * 1-5")
    ranges = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)]
    fields = []
    for text, (lo, hi), label in zip(parts, ranges, ["분", "시", "일", "월", "요일"]):
        vals: set[int] = set()
        try:
            for part in text.split(","):
                step = 1
                if "/" in part:
                    part, st = part.split("/", 1)
                    step = int(st)
                    if step < 1:
                        raise ValueError
                if part == "*":
                    a, b = lo, hi
                elif "-" in part:
                    a, b = map(int, part.split("-", 1))
                else:
                    a = int(part)
                    b = hi if step > 1 else a
                if a < lo or b > hi or a > b:
                    raise ValueError
                vals.update(range(a, b + 1, step))
        except ValueError:
            raise HTTPException(400, f"cron 식의 '{label}' 칸({text})이 올바르지 않습니다. 범위: {lo}~{hi}")
        fields.append(vals)
    if 7 in fields[4]:
        fields[4].discard(7)
        fields[4].add(0)
    return fields, parts[2] != "*", parts[4] != "*"


def normalize_config(kind: str, cfg: dict) -> dict:
    """입력 검사 후 저장할 설정만 남김"""
    if kind not in KINDS:
        raise HTTPException(400, "알 수 없는 예약 방식입니다.")
    if kind == "once":
        try:
            at = datetime.fromisoformat(str(cfg.get("at", "")))
        except ValueError:
            raise HTTPException(400, "실행할 날짜와 시각을 입력하세요.")
        return {"at": at.replace(tzinfo=None, second=0, microsecond=0).isoformat(timespec="minutes")}
    if kind == "interval":
        try:
            every = int(cfg.get("every"))
        except (TypeError, ValueError):
            raise HTTPException(400, "반복 간격을 숫자로 입력하세요.")
        unit = cfg.get("unit")
        if unit not in ("minutes", "hours"):
            raise HTTPException(400, "간격 단위는 분 또는 시간이어야 합니다.")
        minutes = every * (60 if unit == "hours" else 1)
        if not 5 <= minutes <= 30 * 24 * 60:
            raise HTTPException(400, "반복 간격은 5분 이상, 30일 이하로 정하세요.")
        return {"every": every, "unit": unit}
    if kind == "cron":
        parse_cron(cfg.get("expr", ""))
        return {"expr": " ".join(str(cfg["expr"]).split())}
    hh, mm = parse_hhmm(cfg.get("time"))
    out: dict[str, Any] = {"time": f"{hh:02d}:{mm:02d}"}
    if kind == "weekly":
        days = sorted({int(d) for d in cfg.get("days") or [] if str(d).isdigit() and 0 <= int(d) <= 6})
        if not days:
            raise HTTPException(400, "요일을 하나 이상 고르세요.")
        out["days"] = days
    if kind == "monthly":
        day = cfg.get("day")
        if day != "last":
            try:
                day = int(day)
            except (TypeError, ValueError):
                day = 0
            if not 1 <= day <= 31:
                raise HTTPException(400, "날짜는 1일~31일 또는 말일로 고르세요.")
        out["day"] = day
    return out


def last_day(y: int, m: int) -> int:
    return ((datetime(y + (m == 12), m % 12 + 1, 1) - timedelta(days=1)).day)


def compute_next(kind: str, cfg: dict, tz: ZoneInfo, after: datetime) -> datetime | None:
    """after(UTC) 이후의 다음 실행 시각(UTC). 없으면 None"""
    loc = after.astimezone(tz)
    if kind == "once":
        at = datetime.fromisoformat(cfg["at"]).replace(tzinfo=tz)
        return at.astimezone(timezone.utc) if at > after else None
    if kind == "interval":
        return after + timedelta(**{cfg["unit"]: cfg["every"]})
    if kind == "cron":
        (mins, hours, doms, mons, dows), dom_r, dow_r = parse_cron(cfg["expr"])
        start = (loc + timedelta(minutes=1)).replace(second=0, microsecond=0)
        d = start.date()
        for _ in range(366 * 5):
            if d.month in mons:
                dom_ok, dow_ok = d.day in doms, (d.weekday() + 1) % 7 in dows
                if (dom_ok or dow_ok) if (dom_r and dow_r) else (dom_ok and dow_ok):
                    for h in sorted(hours):
                        for m in sorted(mins):
                            cand = datetime(d.year, d.month, d.day, h, m, tzinfo=tz)
                            if cand >= start:
                                return cand.astimezone(timezone.utc)
            d += timedelta(days=1)
        return None
    hh, mm = parse_hhmm(cfg["time"])
    for i in range(0, 400):
        d = loc.date() + timedelta(days=i)
        if kind == "weekly" and d.weekday() not in cfg["days"]:
            continue
        if kind == "monthly":
            target = last_day(d.year, d.month) if cfg["day"] == "last" else min(cfg["day"], last_day(d.year, d.month))
            if d.day != target:
                continue
        cand = datetime(d.year, d.month, d.day, hh, mm, tzinfo=tz)
        if cand > loc:
            return cand.astimezone(timezone.utc)
    return None


def set_sched(sid: str, **fields) -> None:
    cols = ", ".join(f"{k}=?" for k in fields)
    with db() as conn:
        conn.execute(f"UPDATE schedules SET {cols} WHERE id=?", (*fields.values(), sid))


async def fire_schedule(row: sqlite3.Row, now: datetime) -> None:
    sid, kind, cfg = row["id"], row["kind"], json.loads(row["config"])
    due = datetime.fromisoformat(row["next_run"])
    try:
        tz = get_tz(row["tz"])
    except HTTPException:
        tz = ZoneInfo("UTC")
    # 다음 시각을 먼저 정해 두어 같은 예약이 두 번 실행되지 않게 함
    if kind == "once":
        nxt, enabled = None, 0
    elif kind == "interval":
        nxt, step = due, timedelta(**{cfg["unit"]: cfg["every"]})
        while nxt <= now:
            nxt += step
        enabled = 1
    else:
        nxt, enabled = compute_next(kind, cfg, tz, now), 1
    set_sched(sid, next_run=iso_utc(nxt), enabled=enabled, last_run=iso_utc(now))

    if now - due > MISSED_GRACE:
        set_sched(sid, last_status="missed", last_error="콘솔 서버가 꺼져 있어 예정 시각에 실행하지 못했습니다.", last_run_id=None)
        return
    with db() as conn:
        t = conn.execute("SELECT * FROM templates WHERE id=?", (row["template_id"],)).fetchone()
        busy = conn.execute("SELECT 1 FROM runs WHERE template_id=? AND status IN ('queued','running') LIMIT 1",
                            (row["template_id"],)).fetchone()
    if not t:
        set_sched(sid, enabled=0, last_status="error", last_error="템플릿이 삭제되어 예약을 껐습니다.", last_run_id=None)
        return
    if busy:
        set_sched(sid, last_status="skipped", last_error="같은 템플릿의 이전 실행이 아직 끝나지 않아 이번 회차는 건너뛰었습니다.", last_run_id=None)
        return
    pw = None
    if row["vault_secret"]:
        try:
            pw = sched_fernet().decrypt(row["vault_secret"]).decode()
        except Exception:
            set_sched(sid, last_status="error", last_error="저장된 vault 비밀번호를 풀 수 없습니다. 예약에서 비밀번호를 다시 입력하세요.", last_run_id=None)
            return
    try:
        req = RunRequest(playbook=t["playbook"], inventory=t["inventory"], vault_password=pw, **json.loads(t["options"]))
        run = await start_run(req, template_id=t["id"], schedule_id=sid)
        set_sched(sid, last_status="started", last_error=None, last_run_id=run["id"])
        log.info("예약 %s 실행: run %s", sid, run["id"])
    except HTTPException as e:
        msg = e.detail.get("message") if isinstance(e.detail, dict) else str(e.detail)
        set_sched(sid, last_status="error", last_error=msg, last_run_id=None)
    except Exception as e:  # noqa: BLE001
        log.exception("예약 %s 실행 실패", sid)
        set_sched(sid, last_status="error", last_error=str(e), last_run_id=None)


async def scheduler_loop() -> None:
    while True:
        try:
            now = datetime.now(timezone.utc)
            with db() as conn:
                due = conn.execute("SELECT * FROM schedules WHERE enabled=1 AND next_run IS NOT NULL AND next_run <= ?",
                                   (iso_utc(now),)).fetchall()
            for row in due:
                await fire_schedule(row, now)
            for tick in TICK_HOOKS:   # 예: CVE 매일 자동 수집
                await tick(now)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            log.exception("예약 확인 중 오류")
        await asyncio.sleep(10)
