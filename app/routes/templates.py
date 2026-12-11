"""템플릿 API: 미리 정한 플레이북+인벤토리+옵션 저장과 실행"""
from __future__ import annotations

import json
import sqlite3
import uuid
from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..config import INV_DIR, PB_DIR
from ..db import db, now_iso
from ..inventory import has_encrypted_vars, inv_dir
from ..playbooks import resolve_playbook
from ..runner import RunRequest, start_run


router = APIRouter()


class TemplateOptions(BaseModel):
    limit: str = ""
    tags: str = ""
    skip_tags: str = ""
    extra_vars: str = ""
    check: bool = False
    diff: bool = False
    verbosity: int = Field(0, ge=0, le=4)


class TemplateIn(BaseModel):
    name: str = Field(max_length=80)
    description: str = Field("", max_length=500)
    playbook: str
    inventory: str
    options: TemplateOptions = TemplateOptions()


class TemplateRunIn(BaseModel):
    vault_password: str | None = Field(None, max_length=1024)


def template_dict(row: sqlite3.Row, activity: list | None = None) -> dict:
    d = dict(row)
    d["options"] = json.loads(d["options"])
    d["playbook_exists"] = (PB_DIR / d["playbook"]).is_file()
    inv = INV_DIR / d["inventory"]
    d["inventory_exists"] = (inv / "hosts.ini").is_file()
    d["vault"] = d["inventory_exists"] and has_encrypted_vars(inv)
    d["activity"] = activity or []
    return d


def validate_template(body: TemplateIn, tid: str | None) -> TemplateIn:
    body.name = body.name.strip()
    if not body.name:
        raise HTTPException(400, "템플릿 이름을 입력하세요.")
    resolve_playbook(body.playbook)
    inv_dir(body.inventory)
    with db() as conn:
        dup = conn.execute("SELECT id FROM templates WHERE name=? AND id IS NOT ?", (body.name, tid)).fetchone()
    if dup:
        raise HTTPException(409, f"템플릿 '{body.name}'이(가) 이미 있습니다.")
    return body


def get_template_or_404(tid: str) -> sqlite3.Row:
    with db() as conn:
        row = conn.execute("SELECT * FROM templates WHERE id=?", (tid,)).fetchone()
    if not row:
        raise HTTPException(404, "템플릿을 찾을 수 없습니다.")
    return row


@router.get("/api/templates")
def list_templates():
    with db() as conn:
        rows = conn.execute("SELECT * FROM templates ORDER BY name COLLATE NOCASE").fetchall()
        acts: dict[str, list] = {}
        for r in conn.execute("SELECT id, template_id, status, created_at FROM runs WHERE template_id IS NOT NULL "
                              "ORDER BY created_at DESC LIMIT 5000"):
            lst = acts.setdefault(r["template_id"], [])
            if len(lst) < 10:
                lst.append({"id": r["id"], "status": r["status"], "created_at": r["created_at"]})
        nexts = {r["template_id"]: r["n"] for r in conn.execute(
            "SELECT template_id, MIN(next_run) AS n FROM schedules WHERE enabled=1 AND next_run IS NOT NULL GROUP BY template_id")}
    return [{**template_dict(r, list(reversed(acts.get(r["id"], [])))), "next_run": nexts.get(r["id"])} for r in rows]


@router.get("/api/templates/{tid}")
def get_template(tid: str):
    return template_dict(get_template_or_404(tid))


@router.post("/api/templates", status_code=201)
def create_template(body: TemplateIn):
    body = validate_template(body, None)
    tid, now = uuid.uuid4().hex[:12], now_iso()
    with db() as conn:
        conn.execute("INSERT INTO templates VALUES (?,?,?,?,?,?,?,?)",
                     (tid, body.name, body.description, body.playbook, Path(inv_dir(body.inventory)).name,
                      body.options.model_dump_json(), now, now))
    return get_template(tid)


@router.put("/api/templates/{tid}")
def update_template(tid: str, body: TemplateIn):
    get_template_or_404(tid)
    body = validate_template(body, tid)
    with db() as conn:
        conn.execute("UPDATE templates SET name=?, description=?, playbook=?, inventory=?, options=?, updated_at=? WHERE id=?",
                     (body.name, body.description, body.playbook, Path(inv_dir(body.inventory)).name,
                      body.options.model_dump_json(), now_iso(), tid))
    return get_template(tid)


@router.delete("/api/templates/{tid}", status_code=204)
def delete_template(tid: str):
    get_template_or_404(tid)
    with db() as conn:
        conn.execute("DELETE FROM templates WHERE id=?", (tid,))
        conn.execute("DELETE FROM schedules WHERE template_id=?", (tid,))


@router.post("/api/templates/{tid}/run", status_code=201)
async def run_template(tid: str, body: TemplateRunIn):
    t = template_dict(get_template_or_404(tid))
    if not t["playbook_exists"]:
        raise HTTPException(400, f"플레이북 {t['playbook']}이(가) 없어 실행할 수 없습니다. 템플릿을 고쳐 주세요.")
    if not t["inventory_exists"]:
        raise HTTPException(400, f"인벤토리 {t['inventory']}이(가) 없어 실행할 수 없습니다. 템플릿을 고쳐 주세요.")
    req = RunRequest(playbook=t["playbook"], inventory=t["inventory"], vault_password=body.vault_password, **t["options"])
    return await start_run(req, template_id=tid)
