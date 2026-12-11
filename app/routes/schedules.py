"""예약 API: 예약 추가/수정/켜고 끄기/삭제, 다음 실행 미리 보기"""
from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..config import INV_DIR, SERVER_VAULT
from ..db import db, iso_utc, now_iso
from ..inventory import has_encrypted_vars, load_group_vars
from ..routes.templates import get_template_or_404, template_dict
from ..scheduler import compute_next, get_tz, normalize_config
from ..security import sched_fernet


router = APIRouter()


class ScheduleIn(BaseModel):
    template_id: str
    name: str = Field("", max_length=80)
    kind: str
    config: dict[str, Any]
    tz: str = Field("Asia/Seoul", max_length=64)
    enabled: bool = True
    vault_password: str | None = Field(None, max_length=1024)


class SchedulePreviewIn(BaseModel):
    kind: str
    config: dict[str, Any]
    tz: str = Field("Asia/Seoul", max_length=64)


class EnabledIn(BaseModel):
    enabled: bool


def schedule_dict(r: sqlite3.Row) -> dict:
    d = dict(r)
    d["config"] = json.loads(d["config"])
    d["has_vault"] = d.pop("vault_secret") is not None
    d["enabled"] = bool(d["enabled"])
    return d


SCHED_SELECT = ("SELECT s.*, t.name AS template_name, t.inventory AS inventory, r.status AS run_status "
                "FROM schedules s LEFT JOIN templates t ON t.id = s.template_id "
                "LEFT JOIN runs r ON r.id = s.last_run_id")


def get_schedule_or_404(sid: str) -> dict:
    with db() as conn:
        r = conn.execute(SCHED_SELECT + " WHERE s.id=?", (sid,)).fetchone()
    if not r:
        raise HTTPException(404, "예약을 찾을 수 없습니다.")
    return schedule_dict(r)


@router.get("/api/schedules")
def list_schedules(template_id: str | None = None):
    q, args = SCHED_SELECT, ()
    if template_id:
        q, args = q + " WHERE s.template_id=?", (template_id,)
    with db() as conn:
        rows = conn.execute(q + " ORDER BY s.enabled DESC, s.next_run IS NULL, s.next_run", args).fetchall()
    return [schedule_dict(r) for r in rows]


@router.post("/api/schedules/preview")
def preview_schedule(body: SchedulePreviewIn):
    cfg, tz = normalize_config(body.kind, body.config), get_tz(body.tz)
    out, t = [], datetime.now(timezone.utc)
    for _ in range(5):
        t = compute_next(body.kind, cfg, tz, t)
        if not t:
            break
        out.append(iso_utc(t))
        if body.kind == "once":
            break
    if body.kind == "once" and not out:
        raise HTTPException(400, "이미 지난 시각입니다. 앞으로의 날짜와 시각을 고르세요.")
    if not out:
        raise HTTPException(400, "앞으로 5년 안에 실행될 시각이 없습니다. 설정을 확인하세요.")
    return {"next": out}


def save_schedule_common(body: ScheduleIn, sid: str | None, old_secret: bytes | None) -> tuple:
    t = template_dict(get_template_or_404(body.template_id))
    cfg, tz = normalize_config(body.kind, body.config), get_tz(body.tz)
    nxt = compute_next(body.kind, cfg, tz, datetime.now(timezone.utc))
    if body.kind == "once" and not nxt:
        raise HTTPException(400, "이미 지난 시각입니다. 앞으로의 날짜와 시각을 고르세요.")
    secret = old_secret
    needs = t["inventory_exists"] and has_encrypted_vars(INV_DIR / t["inventory"]) and not SERVER_VAULT
    if body.vault_password:
        load_group_vars(INV_DIR / t["inventory"], body.vault_password)   # 틀리면 403
        secret = sched_fernet().encrypt(body.vault_password.encode())
    elif needs and not secret:
        raise HTTPException(400, {"code": "vault", "message": f"{t['inventory']} 인벤토리의 변수가 암호화되어 있습니다. 예약 실행에 쓸 vault 비밀번호를 입력하세요."})
    return cfg, nxt, secret


@router.post("/api/schedules", status_code=201)
def create_schedule(body: ScheduleIn):
    cfg, nxt, secret = save_schedule_common(body, None, None)
    sid = uuid.uuid4().hex[:12]
    with db() as conn:
        conn.execute(
            "INSERT INTO schedules (id, template_id, name, kind, config, tz, enabled, next_run, vault_secret, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (sid, body.template_id, body.name.strip(), body.kind, json.dumps(cfg), body.tz, int(body.enabled),
             iso_utc(nxt), secret, now_iso()))
    return get_schedule_or_404(sid)


@router.put("/api/schedules/{sid}")
def update_schedule(sid: str, body: ScheduleIn):
    get_schedule_or_404(sid)
    with db() as conn:
        old = conn.execute("SELECT vault_secret, template_id FROM schedules WHERE id=?", (sid,)).fetchone()
    keep = old["vault_secret"] if old["template_id"] == body.template_id else None
    cfg, nxt, secret = save_schedule_common(body, sid, keep)
    with db() as conn:
        conn.execute("UPDATE schedules SET template_id=?, name=?, kind=?, config=?, tz=?, enabled=?, next_run=?, vault_secret=? WHERE id=?",
                     (body.template_id, body.name.strip(), body.kind, json.dumps(cfg), body.tz, int(body.enabled),
                      iso_utc(nxt), secret, sid))
    return get_schedule_or_404(sid)


@router.post("/api/schedules/{sid}/enabled")
def toggle_schedule(sid: str, body: EnabledIn):
    s = get_schedule_or_404(sid)
    nxt = s["next_run"]
    if body.enabled:   # 다시 켜면 지금부터 다음 시각을 계산
        nxt = iso_utc(compute_next(s["kind"], s["config"], get_tz(s["tz"]), datetime.now(timezone.utc)))
        if not nxt:
            raise HTTPException(400, "이미 지난 한 번 실행 예약입니다. 날짜를 바꿔 주세요.")
    with db() as conn:
        conn.execute("UPDATE schedules SET enabled=?, next_run=? WHERE id=?", (int(body.enabled), nxt, sid))
    return get_schedule_or_404(sid)


@router.delete("/api/schedules/{sid}", status_code=204)
def delete_schedule(sid: str):
    get_schedule_or_404(sid)
    with db() as conn:
        conn.execute("DELETE FROM schedules WHERE id=?", (sid,))
