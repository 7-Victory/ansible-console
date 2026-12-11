"""ansible-playbook 실행: 실행 대기열, 프로세스 실행/중지, 문법 검사, 실행 기록, 결과 파일, 실행 후 고리(hook)"""
from __future__ import annotations

import asyncio
import json
import os
import re
import shlex
import shutil
import signal
import sqlite3
import uuid
from pathlib import Path

from fastapi import HTTPException
from pydantic import BaseModel, Field

from .config import ANSIBLE_BIN, ARTIFACT_DIR, INV_DIR, MAX_CONCURRENT, PB_DIR, RUN_DIR, SECRET_DIR, SERVER_VAULT, log
from .db import db, now_iso
from .inventory import has_encrypted_vars, inv_dir, load_group_vars
from .playbooks import playbook_name, resolve_playbook


# 실행이 끝날 때마다 불리는 함수들 (run_id를 받는 async 함수). 다른 모듈이 등록함
AFTER_RUN_HOOKS: list = []


SEM = asyncio.Semaphore(MAX_CONCURRENT)


PROCS: dict[str, asyncio.subprocess.Process] = {}


CANCELLED: set[str] = set()


TASKS: set[asyncio.Task] = set()


def run_to_dict(row: sqlite3.Row) -> dict:
    d = dict(row)
    d["options"] = json.loads(d["options"])
    d.pop("recap_done", None)
    d["artifacts"] = list_artifacts(d["id"])
    return d


def list_artifacts(run_id: str) -> list[dict]:
    base = ARTIFACT_DIR / run_id
    if not base.is_dir():
        return []
    out = []
    for f in sorted(base.rglob("*")):
        rel = f.relative_to(base)
        if f.is_file() and not any(part.startswith(".") for part in rel.parts):
            out.append({"name": rel.as_posix(), "size": f.stat().st_size})
            if len(out) >= 200:
                break
    return out


RECAP_RE = re.compile(
    r"^(\S+)\s*:\s*ok=(\d+)\s+changed=(\d+)\s+unreachable=(\d+)\s+failed=(\d+)(?:\s+skipped=(\d+))?", re.M
)


def store_recap(run_id: str) -> None:
    """실행 로그의 PLAY RECAP을 호스트별로 저장 (대시보드의 실패한 호스트 집계용)"""
    path = RUN_DIR / f"{run_id}.log"
    text = path.read_bytes().decode("utf-8", errors="replace") if path.exists() else ""
    text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)
    rows = {}
    for m in RECAP_RE.finditer(text):
        rows[m[1]] = (run_id, m[1], int(m[2]), int(m[3]), int(m[4]), int(m[5]), int(m[6] or 0))
    with db() as conn:
        conn.executemany("INSERT OR REPLACE INTO run_hosts VALUES (?,?,?,?,?,?,?)", rows.values())
        conn.execute("UPDATE runs SET recap_done=1 WHERE id=?", (run_id,))


def backfill_recaps() -> None:
    with db() as conn:
        ids = [r[0] for r in conn.execute(
            "SELECT id FROM runs WHERE recap_done=0 AND status NOT IN ('queued','running')")]
    for run_id in ids:
        store_recap(run_id)


def fetch_run(run_id: str) -> dict | None:
    with db() as conn:
        row = conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
    return run_to_dict(row) if row else None


def update_run(run_id: str, **fields) -> None:
    cols = ", ".join(f"{k}=?" for k in fields)
    with db() as conn:
        conn.execute(f"UPDATE runs SET {cols} WHERE id=?", (*fields.values(), run_id))


def get_run_or_404(run_id: str) -> dict:
    run = fetch_run(run_id)
    if not run:
        raise HTTPException(404, "실행 기록을 찾을 수 없습니다.")
    return run


async def detect_version() -> str | None:
    try:
        proc = await asyncio.create_subprocess_exec(
            ANSIBLE_BIN, "--version",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        )
    except FileNotFoundError:
        log.warning("'%s'을(를) 찾을 수 없습니다. ansible-core 설치를 확인하세요.", ANSIBLE_BIN)
        return None
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), 20)
    except asyncio.TimeoutError:
        proc.kill()
        return None
    lines = out.decode(errors="replace").splitlines()
    return lines[0].strip() if lines else None


def write_secret(run_id: str, password: str) -> Path:
    """실행 동안만 쓰는 vault 비밀번호 파일 (0600, 실행이 끝나면 삭제)"""
    path = SECRET_DIR / f"{run_id}.vault"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(password)
    return path


async def execute(run_id: str, cmd: list[str], secret: Path | None) -> None:
    log_path = RUN_DIR / f"{run_id}.log"
    try:
        async with SEM:
            if run_id in CANCELLED:  # 대기 중에 취소됨
                CANCELLED.discard(run_id)
                return

            update_run(run_id, status="running", started_at=now_iso())
            # SHOW_PER_HOST_START: 서버마다 작업을 시작할 때 "[started TASK: ... on 서버]" 줄을 출력 -> 화면에 진행 중인 서버 표시
            env = {**os.environ, "ANSIBLE_FORCE_COLOR": "1", "PYTHONUNBUFFERED": "1", "ANSIBLE_SHOW_PER_HOST_START": "true"}
            rc: int | None = None

            with open(log_path, "ab", buffering=0) as f:
                try:
                    proc = await asyncio.create_subprocess_exec(
                        *cmd,
                        cwd=PB_DIR,                       # roles/, ansible.cfg를 플레이북 폴더 기준으로 찾음
                        stdin=asyncio.subprocess.DEVNULL,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.STDOUT,
                        env=env,
                        start_new_session=True,           # 중지 시 자식 프로세스까지 함께 종료
                    )
                    PROCS[run_id] = proc
                    assert proc.stdout is not None
                    while chunk := await proc.stdout.read(4096):
                        f.write(chunk)
                    rc = await proc.wait()
                except FileNotFoundError:
                    f.write(
                        f"[console] '{ANSIBLE_BIN}' 실행 파일을 찾을 수 없습니다. "
                        "ansible-core 설치와 PATH를 확인하세요.\n".encode()
                    )
                except Exception as e:  # noqa: BLE001
                    log.exception("run %s failed", run_id)
                    f.write(f"[console] 실행 중 오류: {e}\n".encode())
                finally:
                    PROCS.pop(run_id, None)

            if run_id in CANCELLED:
                status = "cancelled"
                CANCELLED.discard(run_id)
            else:
                status = "success" if rc == 0 else "failed"
            update_run(run_id, status=status, rc=rc, finished_at=now_iso())
            store_recap(run_id)
            for hook in AFTER_RUN_HOOKS:   # 예: CVE 점검 결과 반영
                await hook(run_id)
    finally:
        if secret:
            secret.unlink(missing_ok=True)


async def syntax_check(pb: Path, inv: Path) -> tuple[bool, str]:
    """ansible-playbook --syntax-check 를 바로 실행하고 (통과 여부, 출력) 반환. 실행 기록은 남기지 않음"""
    env = {**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORCE_COLOR": "0"}
    try:
        proc = await asyncio.create_subprocess_exec(
            ANSIBLE_BIN, "--syntax-check", "-i", str(inv), str(pb),
            cwd=PB_DIR, stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, env=env,
        )
    except FileNotFoundError:
        return False, f"'{ANSIBLE_BIN}' 실행 파일을 찾을 수 없습니다. ansible-core 설치와 PATH를 확인하세요."
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), 90)
    except asyncio.TimeoutError:
        proc.kill()
        return False, "문법 검사가 90초 안에 끝나지 않았습니다."
    text = out.decode("utf-8", errors="replace").strip()
    text = text.replace(str(PB_DIR) + "/", "").replace(str(INV_DIR) + "/", "")  # 경로를 짧게
    return proc.returncode == 0, text


def _kill_if_alive(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def check_option(label: str, value: str) -> str:
    value = value.strip()
    if len(value) > 2000 or any(ord(c) < 32 for c in value):
        raise HTTPException(400, f"{label} 값이 올바르지 않습니다.")
    return value


class SyntaxRequest(BaseModel):
    playbook: str
    inventory: str


class RunRequest(BaseModel):
    playbook: str
    inventory: str
    limit: str = ""
    tags: str = ""
    skip_tags: str = ""
    extra_vars: str = ""
    check: bool = False
    diff: bool = False
    verbosity: int = Field(0, ge=0, le=4)
    vault_password: str | None = Field(None, max_length=1024)


async def start_run(req: RunRequest, template_id: str | None = None, schedule_id: str | None = None) -> dict:
    pb = resolve_playbook(req.playbook)
    d = inv_dir(req.inventory)
    run_id = uuid.uuid4().hex

    cmd = [ANSIBLE_BIN, "-i", str(d / "hosts.ini"), str(pb)]
    if req.check:
        cmd.append("--check")
    if req.diff:
        cmd.append("--diff")
    # "--opt=value" 형태로 넘겨 값이 '-'로 시작해도 옵션으로 해석되지 않게 함
    for flag, label, raw in (
        ("--limit", "대상 호스트 제한", req.limit),
        ("--tags", "태그", req.tags),
        ("--skip-tags", "제외 태그", req.skip_tags),
    ):
        if v := check_option(label, raw):
            cmd.append(f"{flag}={v}")
    art = ARTIFACT_DIR / run_id
    art.mkdir(parents=True)
    cmd.append("--extra-vars=" + json.dumps({"console_artifact_dir": str(art), "console_run_id": run_id}))
    if ev := check_option("추가 변수", req.extra_vars):
        if ev.startswith("@"):
            raise HTTPException(400, "추가 변수에 '@파일' 형식은 쓸 수 없습니다.")
        cmd.append(f"--extra-vars={ev}")
    if req.verbosity:
        cmd.append("-" + "v" * req.verbosity)

    secret = None
    if req.vault_password:
        load_group_vars(d, req.vault_password)  # 틀린 비밀번호면 여기서 403
        secret = write_secret(run_id, req.vault_password)
        cmd.append(f"--vault-password-file={secret}")
    elif has_encrypted_vars(d) and not SERVER_VAULT:
        raise HTTPException(400, f"{d.name} 인벤토리에는 암호화된 변수가 있습니다. vault 비밀번호를 입력하세요.")

    # 문법 검사를 통과해야 실행 (실패하면 실행 기록을 만들지 않음)
    ok, output = await syntax_check(pb, d / "hosts.ini")
    if not ok:
        if secret:
            secret.unlink(missing_ok=True)
        shutil.rmtree(art, ignore_errors=True)
        raise HTTPException(422, {"code": "syntax", "message": "문법 검사를 통과하지 못해 실행하지 않았습니다.", "output": output})

    options = req.model_dump(exclude={"vault_password"})
    options["playbook"] = playbook_name(pb)   # 실행 기록에는 폴더를 포함한 이름 (CVE 폴더면 "cve/파일.yml")
    options["inventory"] = d.name
    options["vault"] = bool(req.vault_password)
    # 화면에 보여 줄 명령어에는 임시 비밀번호 파일 경로 대신 안내 문구를 씀
    shown = ["--vault-password-file=(실행할 때 입력)" if c.startswith("--vault-password-file=") else c for c in cmd]
    (RUN_DIR / f"{run_id}.log").touch()
    with db() as conn:
        conn.execute(
            "INSERT INTO runs (id, playbook, inventory, options, command, status, created_at, template_id, schedule_id) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (run_id, playbook_name(pb), d.name, json.dumps(options, ensure_ascii=False), shlex.join(shown), "queued", now_iso(),
             template_id, schedule_id),
        )
    task = asyncio.create_task(execute(run_id, cmd, secret))
    TASKS.add(task)
    task.add_done_callback(TASKS.discard)
    return fetch_run(run_id)


def ensure_not_running(column: str, value: str) -> None:
    with db() as conn:
        busy = conn.execute(
            f"SELECT 1 FROM runs WHERE {column}=? AND status IN ('queued','running') LIMIT 1", (value,)).fetchone()
    if busy:
        raise HTTPException(409, "실행 중이거나 대기 중인 작업이 있어 이름을 바꿀 수 없습니다. 끝난 뒤 다시 시도하세요.")


def rename_in_history(column: str, old: str, new: str) -> None:
    """실행 기록이 새 이름을 가리키게 해서, 다시 실행과 대시보드 집계가 이어지게 함"""
    with db() as conn:
        conn.execute(
            f"UPDATE runs SET {column}=?, options=json_set(options, '$.{column}', ?) WHERE {column}=?",
            (new, new, old))
        conn.execute(f"UPDATE templates SET {column}=? WHERE {column}=?", (new, old))
