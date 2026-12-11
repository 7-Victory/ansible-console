"""SQLite 연결, 테이블 만들기와 이전(migration), 키-값 설정 저장(kv), 시각 문자열"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any


from .config import DB_PATH


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with db() as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS runs (
                id TEXT PRIMARY KEY,
                playbook TEXT NOT NULL,
                inventory TEXT NOT NULL,
                options TEXT NOT NULL,
                command TEXT NOT NULL,
                status TEXT NOT NULL,
                rc INTEGER,
                created_at TEXT NOT NULL,
                started_at TEXT,
                finished_at TEXT
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS run_hosts (
                run_id TEXT NOT NULL,
                host TEXT NOT NULL,
                ok INTEGER, changed INTEGER, unreachable INTEGER, failed INTEGER, skipped INTEGER,
                PRIMARY KEY (run_id, host)
            )"""
        )
        cols = {r[1] for r in conn.execute("PRAGMA table_info(runs)")}
        if "recap_done" not in cols:
            conn.execute("ALTER TABLE runs ADD COLUMN recap_done INTEGER NOT NULL DEFAULT 0")
        if "template_id" not in cols:
            conn.execute("ALTER TABLE runs ADD COLUMN template_id TEXT")
        if "schedule_id" not in cols:
            conn.execute("ALTER TABLE runs ADD COLUMN schedule_id TEXT")
        conn.execute(
            """CREATE TABLE IF NOT EXISTS schedules (
                id TEXT PRIMARY KEY,
                template_id TEXT NOT NULL,
                name TEXT NOT NULL DEFAULT '',
                kind TEXT NOT NULL,
                config TEXT NOT NULL,
                tz TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                next_run TEXT,
                last_run TEXT,
                last_status TEXT,
                last_run_id TEXT,
                last_error TEXT,
                vault_secret BLOB,
                created_at TEXT NOT NULL
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS templates (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT '',
                playbook TEXT NOT NULL,
                inventory TEXT NOT NULL,
                options TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )"""
        )
        conn.execute("CREATE INDEX IF NOT EXISTS runs_created ON runs(created_at)")
        # 서버가 재시작되면 진행 중이던 실행은 중단된 것으로 표시
        conn.execute(
            "UPDATE runs SET status='interrupted', finished_at=? WHERE status IN ('queued','running')",
            (now_iso(),),
        )


def iso_utc(dt: datetime | None) -> str | None:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds") if dt else None


def kv_get(key: str, default: Any = None) -> Any:
    with db() as conn:
        r = conn.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
    return json.loads(r[0]) if r else default


def kv_set(key: str, value: Any) -> None:
    with db() as conn:
        if value is None:
            conn.execute("DELETE FROM kv WHERE key=?", (key,))
        else:
            conn.execute("INSERT OR REPLACE INTO kv VALUES (?,?)", (key, json.dumps(value, ensure_ascii=False)))
