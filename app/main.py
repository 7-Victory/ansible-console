"""
Ansible Console
- 웹에서 인벤토리/플레이북 관리, ansible-playbook 실행과 실시간 결과 확인
- 템플릿, 예약 실행, CVE 취약점 점검

이 파일은 앱을 만들고, 시작/종료 처리를 하고, API 경로(routes)를 연결하는 일만 합니다.
실행: uvicorn app.main:app --host 127.0.0.1 --port 8000   (워커는 1개로)
"""
from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI

from .config import ARTIFACT_DIR, DATA_DIR, FILES_DIR, INV_DIR, KEY_DIR, PB_DIR, RUN_DIR, SECRET_DIR, log
from .cve.service import cve_startup
from .db import init_db
from .inventory import migrate_inventories, seed_inventory_example
from .playbooks import seed_playbook_examples
from .routes import (cve, dashboard, files, hostkeys, inventories, inventory_import, keys, pages, playbooks, runs,
                     schedules, templates)
from .runner import PROCS, _kill_if_alive, backfill_recaps, detect_version
from .scheduler import scheduler_loop
from .security import require_auth
from .variables import load_known_vars


@asynccontextmanager
async def lifespan(app: FastAPI):
    # 데이터 폴더 준비 (비밀값 폴더는 콘솔 실행 계정만 접근)
    for d in (INV_DIR, PB_DIR, RUN_DIR, ARTIFACT_DIR, FILES_DIR):
        d.mkdir(parents=True, exist_ok=True)
    SECRET_DIR.mkdir(mode=0o700, exist_ok=True)
    KEY_DIR.mkdir(mode=0o700, exist_ok=True)
    os.chmod(KEY_DIR, 0o700)
    os.chmod(SECRET_DIR, 0o700)
    for leftover in SECRET_DIR.iterdir():   # 비정상 종료로 남은 비밀번호 파일 정리
        leftover.unlink(missing_ok=True)

    init_db()
    backfill_recaps()
    migrate_inventories()
    seed_inventory_example()
    seed_playbook_examples()
    cve_startup()                      # CVE 테이블, 점검 플레이북, 실행 종료/스케줄러 고리 등록
    app.state.ansible_version = await detect_version()
    await load_known_vars()
    sched_task = asyncio.create_task(scheduler_loop())
    log.info("데이터 폴더: %s", DATA_DIR)
    yield
    sched_task.cancel()
    for proc in list(PROCS.values()):
        _kill_if_alive(proc)


app = FastAPI(title="Ansible Console", lifespan=lifespan, dependencies=[Depends(require_auth)])

for module in (pages, runs, inventories, hostkeys, files, keys, inventory_import, templates, schedules, cve, dashboard,
               playbooks):
    app.include_router(module.router)
