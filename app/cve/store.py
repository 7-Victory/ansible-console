"""CVE 테이블 만들기, 점검 대상 인벤토리와 시간대 설정 읽기"""
from __future__ import annotations

import json
import sqlite3
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


from ..config import INV_DIR, INV_NAME_RE
from ..db import db, kv_get


def init_cve_db() -> None:
    with db() as conn:
        conn.executescript(
            """CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE IF NOT EXISTS cves (
                id TEXT PRIMARY KEY, published TEXT, last_modified TEXT, vuln_status TEXT,
                score REAL, cvss_version TEXT, vector TEXT, description TEXT,
                matches TEXT NOT NULL DEFAULT '[]', products TEXT NOT NULL DEFAULT '[]',
                categories TEXT NOT NULL DEFAULT '[]', keyword_only INTEGER NOT NULL DEFAULT 0,
                refs TEXT NOT NULL DEFAULT '[]', status TEXT NOT NULL DEFAULT 'pending',
                affected INTEGER NOT NULL DEFAULT 0, review INTEGER NOT NULL DEFAULT 0,
                fetched_at TEXT, evaluated_at TEXT);
            CREATE INDEX IF NOT EXISTS cves_pub ON cves(published);
            CREATE TABLE IF NOT EXISTS cve_assets (
                inventory TEXT, host TEXT, product TEXT, version TEXT, source TEXT, running INTEGER,
                path TEXT, detail TEXT, scanned_at TEXT, run_id TEXT);
            CREATE INDEX IF NOT EXISTS cve_assets_i ON cve_assets(inventory, host, product);
            CREATE TABLE IF NOT EXISTS cve_host_status (
                inventory TEXT, host TEXT, grp TEXT, ok INTEGER, message TEXT, scanned_at TEXT, run_id TEXT,
                PRIMARY KEY (inventory, host, grp));
            CREATE TABLE IF NOT EXISTS cve_scans (
                inventory TEXT, grp TEXT, scanned_at TEXT, run_id TEXT, PRIMARY KEY (inventory, grp));
            CREATE TABLE IF NOT EXISTS cve_results (
                cve_id TEXT, inventory TEXT, host TEXT, product TEXT, version TEXT, source TEXT,
                verdict TEXT, reason TEXT);
            CREATE INDEX IF NOT EXISTS cve_results_c ON cve_results(cve_id);
            CREATE TABLE IF NOT EXISTS cve_ignored (id TEXT PRIMARY KEY, deleted_at TEXT);"""
        )
        if "severity" not in {r[1] for r in conn.execute("PRAGMA table_info(cves)")}:
            conn.execute("ALTER TABLE cves ADD COLUMN severity TEXT NOT NULL DEFAULT 'CRITICAL'")
        # NVD가 영향 제품(CPE)을 분석하지 않은 CVE는 보관하지 않음 (분석이 끝나면 수정되어 다음 수집에 다시 잡힘)
        conn.execute("DELETE FROM cve_results WHERE cve_id IN (SELECT id FROM cves WHERE matches='[]')")
        conn.execute("DELETE FROM cves WHERE matches='[]'")
        cols = {r[1] for r in conn.execute("PRAGMA table_info(runs)")}
        if "cve_processed" not in cols:
            conn.execute("ALTER TABLE runs ADD COLUMN cve_processed INTEGER NOT NULL DEFAULT 0")


def cve_targets() -> list[str]:
    """CVE 설정에서 고른 자동 점검 대상 인벤토리 (매일 수집 뒤 자동 점검, 자산 점검 실행)"""
    return [i for i in kv_get("cve.inventories", []) if (INV_DIR / i / "hosts.ini").is_file()]


def all_inventories() -> list[str]:
    """모든 인벤토리 ("점검하기"에서 고를 수 있음)"""
    return sorted(d.name for d in INV_DIR.iterdir()
                  if d.is_dir() and INV_NAME_RE.match(d.name) and (d / "hosts.ini").is_file()) if INV_DIR.is_dir() else []


def judged_inventories() -> list[str]:
    """판정과 서버별 판정 화면에 쓰는 인벤토리: 자동 점검 대상 + "점검하기"로 직접 점검한 적이 있는 인벤토리"""
    with db() as conn:
        scanned = [r[0] for r in conn.execute("SELECT DISTINCT inventory FROM cve_scans ORDER BY inventory")]
    return list(dict.fromkeys([*cve_targets(), *(i for i in scanned if (INV_DIR / i / "hosts.ini").is_file())]))


def cve_tz() -> ZoneInfo:
    try:
        return ZoneInfo(kv_get("cve.tz", "Asia/Seoul"))
    except (ZoneInfoNotFoundError, ValueError):
        return ZoneInfo("Asia/Seoul")


def cve_row(r: sqlite3.Row) -> dict:
    d = dict(r)
    for k in ("matches", "products", "categories", "refs"):
        d[k] = json.loads(d[k] or "[]")
    return d
