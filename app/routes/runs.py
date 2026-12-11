"""실행 API: 실행 시작, 문법 검사, 기록 조회, 실시간 로그(SSE), 중지, 결과 파일 내려받기"""
from __future__ import annotations

import asyncio
import codecs
import json
import os
import re
import shutil
import signal
import time
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse

from ..config import ACTIVE, ARTIFACT_DIR, RUN_DIR
from ..db import db, now_iso
from ..inventory import inv_dir
from ..playbooks import resolve_playbook
from ..runner import CANCELLED, PROCS, RunRequest, SyntaxRequest, _kill_if_alive, fetch_run, get_run_or_404, run_to_dict, start_run, syntax_check, update_run


router = APIRouter()


@router.post("/api/runs", status_code=201)
async def create_run(req: RunRequest):
    return await start_run(req)


@router.post("/api/syntax-check")
async def run_syntax_check(req: SyntaxRequest):
    pb = resolve_playbook(req.playbook)
    d = inv_dir(req.inventory)
    ok, output = await syntax_check(pb, d / "hosts.ini")
    return {"ok": ok, "output": output}


@router.get("/api/runs")
def list_runs(limit: int = 50):
    limit = max(1, min(limit, 500))
    with db() as conn:
        rows = conn.execute("SELECT * FROM runs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return [run_to_dict(r) for r in rows]


@router.get("/api/runs/{run_id}")
def get_run(run_id: str):
    return get_run_or_404(run_id)


@router.get("/api/runs/{run_id}/log", response_class=PlainTextResponse)
def get_run_log(run_id: str):
    get_run_or_404(run_id)
    path = RUN_DIR / f"{run_id}.log"
    text = path.read_bytes().decode("utf-8", errors="replace") if path.exists() else ""
    return PlainTextResponse(
        # 다운로드용은 색상 코드와 화면 표시용 서버별 작업 시작 줄("[started TASK: ... on 서버]")을 뺌
        re.sub(r"(?m)^ \[started .* on .+\]\r?\n", "", re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)),
        headers={"Content-Disposition": f'attachment; filename="run-{run_id[:8]}.log"'},
    )


@router.get("/api/runs/{run_id}/artifacts/{path:path}")
def download_artifact(run_id: str, path: str):
    get_run_or_404(run_id)
    base = (ARTIFACT_DIR / run_id).resolve()
    target = (base / path).resolve()
    if not target.is_relative_to(base) or not target.is_file() or any(p.startswith(".") for p in Path(path).parts):
        raise HTTPException(404, "결과 파일을 찾을 수 없습니다.")
    return FileResponse(target, filename=target.name)


@router.get("/api/runs/{run_id}/stream")
async def stream_run(run_id: str):
    """로그를 Server-Sent Events로 처음부터 끝까지 전송. 실행이 끝나면 'end' 이벤트를 보냄"""
    get_run_or_404(run_id)
    log_path = RUN_DIR / f"{run_id}.log"

    def read_from(pos: int) -> bytes:
        try:
            with open(log_path, "rb") as f:
                f.seek(pos)
                return f.read(65536)
        except FileNotFoundError:
            return b""

    async def gen():
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        pos, last_ping, finished, run = 0, time.monotonic(), False, None
        while True:
            chunk = read_from(pos)
            if chunk:
                pos += len(chunk)
                if text := decoder.decode(chunk):
                    yield f"data: {json.dumps(text)}\n\n"
                continue
            if finished:
                if tail := decoder.decode(b"", final=True):
                    yield f"data: {json.dumps(tail)}\n\n"
                yield f"event: end\ndata: {json.dumps(run)}\n\n"
                return
            run = fetch_run(run_id)
            if run is None:
                return
            if run["status"] not in ACTIVE:
                finished = True  # 종료 직전에 써진 내용을 한 번 더 읽고 끝냄
                continue
            if time.monotonic() - last_ping > 15:
                yield ": ping\n\n"
                last_ping = time.monotonic()
            await asyncio.sleep(0.4)

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.post("/api/runs/{run_id}/cancel")
async def cancel_run(run_id: str):
    run = get_run_or_404(run_id)
    if run["status"] not in ACTIVE:
        raise HTTPException(409, "이미 끝난 실행입니다.")
    CANCELLED.add(run_id)
    proc = PROCS.get(run_id)
    if proc and proc.returncode is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        asyncio.get_running_loop().call_later(10, _kill_if_alive, proc)
    elif run["status"] == "queued":
        update_run(run_id, status="cancelled", finished_at=now_iso())
    return {"ok": True}


@router.delete("/api/runs/{run_id}", status_code=204)
def delete_run(run_id: str):
    run = get_run_or_404(run_id)
    if run["status"] in ACTIVE:
        raise HTTPException(409, "실행 중인 기록은 삭제할 수 없습니다.")
    with db() as conn:
        conn.execute("DELETE FROM runs WHERE id=?", (run_id,))
        conn.execute("DELETE FROM run_hosts WHERE run_id=?", (run_id,))
    (RUN_DIR / f"{run_id}.log").unlink(missing_ok=True)
    shutil.rmtree(ARTIFACT_DIR / run_id, ignore_errors=True)
