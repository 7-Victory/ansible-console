"""대시보드 API: 숫자 칸, 실행 상태 그래프, 최근 플레이북과 실행"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from ansible.parsing.vault import is_encrypted
from fastapi import APIRouter, HTTPException

from ..config import INV_DIR, INV_NAME_RE, PB_DIR
from ..db import db
from ..inventory import group_var_files, read_inventory
from ..playbooks import playbook_files, playbook_has_error, playbook_name
from ..runner import run_to_dict


router = APIRouter()


PERIODS = {   # 기간: (전체 길이, 한 칸 크기)
    "day": (timedelta(hours=24), timedelta(hours=1)),
    "week": (timedelta(days=7), timedelta(hours=6)),
    "2weeks": (timedelta(days=14), timedelta(hours=12)),
    "month": (timedelta(days=30), timedelta(days=1)),
}


FAILED_STATUSES = ("failed", "interrupted")


def job_type_of(options: dict) -> str:
    if options.get("syntax_check"):
        return "syntax"
    return "check" if options.get("check") else "run"


@router.get("/api/dashboard")
def dashboard(period: str = "day", job_type: str = "all", tz: int = 0):
    """tz: 브라우저의 Date.getTimezoneOffset() 값(분). 시간 칸을 사용자 시간대 기준으로 나눔"""
    if period not in PERIODS:
        raise HTTPException(400, "알 수 없는 기간입니다.")
    if job_type not in ("all", "run", "check", "syntax"):
        raise HTTPException(400, "알 수 없는 실행 종류입니다.")
    tz = max(-900, min(900, tz))

    # 1) 숫자 타일
    inventories = [d for d in sorted(INV_DIR.iterdir(), key=lambda p: p.name.lower())
                   if d.is_dir() and INV_NAME_RE.match(d.name) and (d / "hosts.ini").is_file()]
    inv_hosts: dict[str, set[str]] = {}
    plaintext_invs = []
    for d in inventories:
        inv = read_inventory(d)
        inv_hosts[d.name] = {h["name"] for g in inv["groups"] for h in g["hosts"]}
        for f in group_var_files(d):
            with open(f, "rb") as fh:
                if not is_encrypted(fh.read(64)):
                    plaintext_invs.append(d.name)
                    break
    playbooks = playbook_files()
    broken_playbooks = [playbook_name(p) for p in playbooks if playbook_has_error(p)]

    # 실패한 호스트: 지금 인벤토리에 있는 서버 중, 가장 최근 실행 결과가 실패/접속 불가인 서버
    failed_hosts, seen = [], set()
    with db() as conn:
        rows = conn.execute(
            "SELECT r.id, r.inventory, r.created_at, h.host, h.failed, h.unreachable "
            "FROM run_hosts h JOIN runs r ON r.id = h.run_id ORDER BY r.created_at DESC"
        ).fetchall()
    for r in rows:
        key = (r["inventory"], r["host"])
        if key in seen:
            continue
        seen.add(key)
        if r["host"] in inv_hosts.get(r["inventory"], ()) and (r["failed"] or r["unreachable"]):
            failed_hosts.append({"inventory": r["inventory"], "host": r["host"], "run_id": r["id"]})

    counts = {
        "hosts": sum(len(v) for v in inv_hosts.values()),
        "failed_hosts": len(failed_hosts),
        "inventories": len(inventories),
        "plaintext_inventories": len(plaintext_invs),
        "playbooks": len(playbooks),
        "broken_playbooks": len(broken_playbooks),
    }

    # 2) 실행 상태 그래프 (사용자 시간대 기준으로 칸을 맞춤)
    span, step = PERIODS[period]
    step_s, offset_s = step.total_seconds(), -tz * 60
    now_local = datetime.now(timezone.utc).timestamp() + offset_s
    end_local = now_local - (now_local % step_s) + step_s
    start_local = end_local - span.total_seconds()
    n = int(span / step)
    start_utc = datetime.fromtimestamp(start_local - offset_s, timezone.utc)
    success, failed = [0] * n, [0] * n
    with db() as conn:
        recent_rows = conn.execute(
            "SELECT status, options, created_at FROM runs WHERE created_at >= ?", (start_utc.isoformat(),)
        ).fetchall()
    for r in recent_rows:
        if job_type != "all" and job_type_of(json.loads(r["options"])) != job_type:
            continue
        i = int((datetime.fromisoformat(r["created_at"]).timestamp() + offset_s - start_local) // step_s)
        if 0 <= i < n:
            if r["status"] == "success":
                success[i] += 1
            elif r["status"] in FAILED_STATUSES:
                failed[i] += 1
    labels = [(start_utc + step * i).isoformat() for i in range(n + 1)]

    # 3) 최근 사용한 플레이북 (최근 10번의 결과)과 4) 최근 실행
    with db() as conn:
        all_rows = conn.execute(
            "SELECT * FROM runs ORDER BY created_at DESC LIMIT 3000").fetchall()
    templates: dict[str, dict] = {}
    for r in all_rows:
        t = templates.get(r["playbook"])
        if t is None:
            t = templates[r["playbook"]] = {
                "playbook": r["playbook"], "last_used": r["created_at"],
                "last_options": json.loads(r["options"]),
                "exists": (PB_DIR / r["playbook"]).is_file(), "activity": [],
            }
        if len(t["activity"]) < 10:
            t["activity"].append({"id": r["id"], "status": r["status"], "created_at": r["created_at"]})
    for t in templates.values():
        t["activity"].reverse()   # 왼쪽이 오래된 실행, 오른쪽이 최근 실행

    return {
        "counts": counts,
        "failed_hosts": failed_hosts[:50],
        "plaintext_inventories": plaintext_invs,
        "broken_playbooks": broken_playbooks,
        "chart": {"labels": labels, "success": success, "failed": failed, "step_hours": step_s / 3600},
        "templates": list(templates.values())[:50],
        "recent": [run_to_dict(r) for r in all_rows[:5]],
    }
