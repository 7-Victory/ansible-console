"""CVE 흐름: 매일 수집 -> 판정 -> 해당 제품 점검 플레이북 실행 -> 결과 반영"""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone

from fastapi import HTTPException

from ..config import ARTIFACT_DIR, INV_DIR, PB_DIR, SERVER_VAULT, log
from .catalog import CVE_GROUPS, GROUP_FILE, PRODUCT_GROUP, cpe_category, seed_cve_files
from .custom import custom_key, custom_playbook_index, judge_playbooks, uncategorized_keys
from .matching import evaluate_cves
from .nvd import CVE_WINDOW, fetch_window, nvd_api_key, nvd_fetch, nvd_fetch_ids, store_cves
from .store import cve_targets, cve_tz, init_cve_db
from ..db import db, iso_utc, kv_get, kv_set, now_iso
from ..inventory import has_encrypted_vars
from ..runner import AFTER_RUN_HOOKS, RunRequest, fetch_run, start_run
from ..scheduler import MISSED_GRACE, TICK_HOOKS, compute_next
from ..security import secret_get


CVE_BUSY: set[str] = set()   # "fetch" 실행 중 표시


PIPE_TASKS: set[asyncio.Task] = set()   # 수집 작업 참조 보관 (참조가 없으면 실행 중에 정리될 수 있음)


def start_pipeline(trigger: str, last_24h: bool = False) -> None:
    task = asyncio.create_task(cve_pipeline(trigger, last_24h))
    PIPE_TASKS.add(task)
    task.add_done_callback(PIPE_TASKS.discard)


def process_cve_scan(run_id: str) -> bool:
    """실행이 끝난 뒤 결과 파일(cve_scan.json)이 있으면 자산 정보로 반영"""
    path = ARTIFACT_DIR / run_id / "cve_scan.json"
    run = fetch_run(run_id)
    if not run or not path.is_file():
        return False
    with db() as conn:
        if conn.execute("SELECT cve_processed FROM runs WHERE id=?", (run_id,)).fetchone()[0]:
            return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        log.warning("CVE 점검 결과를 읽지 못했습니다: %s", path)
        return False
    inv = run["inventory"]
    raw = [x for x in data.get("products") or [] if isinstance(x, str)] if isinstance(data.get("products"), list) else []
    groups = [g for g in raw if g in CVE_GROUPS]
    # 사용자 플레이북의 제품 키("vendor:product"). 점검 상태와 자산을 이 키로 저장
    custom = list(dict.fromkeys(k for k in (custom_key(x) for x in raw if x not in CVE_GROUPS) if k))
    products = {p for g in groups for p in CVE_GROUPS[g]} | set(custom)
    keys = groups + custom          # cve_host_status, cve_scans의 grp
    if not keys:
        log.warning("CVE 점검 결과 파일에 점검한 제품(products)이 없습니다: %s", path)
        with db() as conn:
            conn.execute("UPDATE runs SET cve_processed=1 WHERE id=?", (run_id,))
        return False
    now = now_iso()
    with db() as conn:
        for host, h in (data.get("hosts") or {}).items():
            h = h if isinstance(h, dict) else {}
            # Ansible 버전에 따라 참/거짓이 문자열("True")로 저장될 수 있어 직접 판단
            ok = h.get("ok") in (True, 1, "True", "true", "1")
            for g in keys:
                conn.execute("INSERT OR REPLACE INTO cve_host_status VALUES (?,?,?,?,?,?,?)",
                             (inv, host, g, int(ok), str(h.get("msg") or "")[:300], now, run_id))
            if not ok:
                continue
            conn.execute(f"DELETE FROM cve_assets WHERE inventory=? AND host=? AND product IN ({','.join('?' * len(products))})",
                         (inv, host, *products))
            for line in h.get("lines") if isinstance(h.get("lines"), list) else []:
                f = str(line).split("|")
                if len(f) < 7 or f[0] != "P":
                    continue
                prod = f[1] if f[1] in products else custom_key(f[1])
                if prod not in products:
                    continue
                conn.execute("INSERT INTO cve_assets VALUES (?,?,?,?,?,?,?,?,?,?)",
                             (inv, host, prod, f[2][:100], f[3][:300], int(f[4]) if f[4].isdigit() else 0, f[5][:300],
                              "|".join(f[6:])[:300], now, run_id))
        for g in keys:
            conn.execute("INSERT OR REPLACE INTO cve_scans VALUES (?,?,?,?)", (inv, g, now, run_id))
        conn.execute("UPDATE runs SET cve_processed=1 WHERE id=?", (run_id,))
    evaluate_cves(products)
    return True


def cve_run_busy(playbook: str, inventory: str) -> bool:
    with db() as conn:
        return bool(conn.execute("SELECT 1 FROM runs WHERE playbook=? AND inventory=? AND status IN ('queued','running')",
                                 (playbook, inventory)).fetchone())


async def launch_cve_runs(playbooks: list[str], inventories: list[str] | None = None,
                          limits: dict[str, str] | None = None, passwords: dict[str, str] | None = None) -> dict:
    """점검 플레이북을 대상 인벤토리에 실행. {'runs': [...], 'errors': [...]}
    limits: 인벤토리별 대상 서버 제한(--limit), passwords: 이번 실행에만 쓰는 vault 비밀번호(저장 안 함)"""
    out = {"runs": [], "errors": []}
    limits, passwords = limits or {}, passwords or {}
    for inv in inventories if inventories is not None else cve_targets():
        pw = None
        if has_encrypted_vars(INV_DIR / inv) and not SERVER_VAULT:
            pw = passwords.get(inv) or secret_get(f"cve.vault.{inv}")
            if not pw:
                out["errors"].append(f"{inv}: vault 비밀번호가 설정되지 않아 점검하지 못했습니다. CVE 설정에서 입력하세요.")
                continue
        for pb in playbooks:
            if not (PB_DIR / pb).is_file():
                out["errors"].append(f"{pb} 플레이북이 없습니다.")
                continue
            if cve_run_busy(pb, inv):
                continue
            try:
                run = await start_run(RunRequest(playbook=pb, inventory=inv, vault_password=pw, limit=limits.get(inv, "")))
                out["runs"].append(run["id"])
            except HTTPException as e:
                msg = e.detail.get("message") if isinstance(e.detail, dict) else e.detail
                out["errors"].append(f"{inv} / {pb}: {msg}")
    if out["errors"]:
        log.warning("CVE 점검 실행 문제: %s", out["errors"])
    return out


async def launch_checks_for(cve_ids: list[str]) -> tuple[list[str], dict]:
    """CVE들의 영향 제품에 해당하는 점검 플레이북만 실행. (제품 묶음, 실행 결과)
    콘솔 기본 점검 플레이북 + 같은 제품(vendor:product)으로 연결된, 자동 판정 형식의 사용자 플레이북"""
    cats: set[str] = set()
    ckeys: set[str] = set()
    with db() as conn:
        for cid in cve_ids:
            r = conn.execute("SELECT categories, matches FROM cves WHERE id=?", (cid,)).fetchone()
            if r:
                cats |= set(json.loads(r[0]))
                ckeys |= uncategorized_keys(json.loads(r[1]))
    groups = sorted({PRODUCT_GROUP[p] for p in cats})
    custom = judge_playbooks(ckeys, custom_playbook_index()) if ckeys else []
    labels = groups + sorted({k for k, _ in custom})
    playbooks = [GROUP_FILE[g] for g in groups] + list(dict.fromkeys(n for _, n in custom))
    if not playbooks or not cve_targets():
        return labels, {"runs": [], "errors": []}
    return labels, await launch_cve_runs(playbooks)


async def cve_import_ids(ids: list[str]) -> dict:
    """ID를 지정해 NVD에서 불러옴. 등급과 상관없이 받고, 삭제 목록에 있던 것도 다시 살림"""
    if "fetch" in CVE_BUSY:
        raise RuntimeError("NVD에서 가져오는 중입니다. 끝난 뒤 다시 시도하세요.")
    CVE_BUSY.add("fetch")
    try:
        api_key, _ = nvd_api_key()
        got = await asyncio.to_thread(nvd_fetch_ids, ids, api_key)
    finally:
        CVE_BUSY.discard("fetch")
    records = [rec for _, rec, _ in got if rec]
    with db() as conn:
        existed = {r[0] for r in conn.execute(
            f"SELECT id FROM cves WHERE id IN ({','.join('?' * len(records))})", [r["id"] for r in records])} if records else set()
        conn.executemany("DELETE FROM cve_ignored WHERE id=?", [(r["id"],) for r in records])
    store_cves(records, force=True)
    evaluate_cves()
    groups, launched = await launch_checks_for([r["id"] for r in records])
    results = []
    for cid, rec, reason in got:
        if rec:
            results.append({"id": cid, "ok": True, "message": "다시 불러왔습니다" if cid in existed else "불러왔습니다",
                            "severity": rec["severity"], "score": rec["score"], "supported": bool(rec["categories"])})
        else:
            results.append({"id": cid, "ok": False, "message": reason})
    return {"results": results, "groups": groups, "runs": launched["runs"], "errors": launched["errors"]}


def delete_cves(ids: list[str]) -> int:
    """목록에서 지우고 삭제 목록에 넣어, 매일 수집에서 다시 들어오지 않게 함"""
    now = now_iso()
    with db() as conn:
        n = 0
        for cid in ids:
            n += conn.execute("DELETE FROM cves WHERE id=?", (cid,)).rowcount
            conn.execute("DELETE FROM cve_results WHERE cve_id=?", (cid,))
            conn.execute("INSERT OR REPLACE INTO cve_ignored VALUES (?,?)", (cid, now))
    return n


async def cve_pipeline(trigger: str, last_24h: bool = False) -> None:
    """NVD 수집 -> 저장 -> 판정 -> 새 치명 CVE의 제품 점검 플레이북 실행
    last_24h: 화면의 "최근 24시간 가져오기". 지난 수집 이후 빈틈과 상관없이 최근 24시간만 가져옴"""
    if "fetch" in CVE_BUSY:
        return
    CVE_BUSY.add("fetch")
    kv_set("cve.state", {"status": "running", "trigger": trigger, "started": now_iso()})
    try:
        end = datetime.now(timezone.utc).replace(microsecond=0)
        prev_end = kv_get("cve.last_end")
        # 자동 수집은 마지막 성공 이후 빈틈 없이 (최소 24시간), "최근 24시간 가져오기"는 24시간만
        start = end - CVE_WINDOW if last_24h else fetch_window(end, prev_end)
        api_key, key_note = nvd_api_key()
        records = await asyncio.to_thread(nvd_fetch, start, end, api_key)
        changed = store_cves(records)
        evaluate_cves()
        # 24시간만 가져왔을 때 그 앞에 빈틈이 있으면 마지막 성공 시각을 그대로 두어 다음 자동 수집이 빈틈을 채우게 함
        if not last_24h or fetch_window(end, prev_end) >= start:
            kv_set("cve.last_end", end.isoformat())
        groups, launched = await launch_checks_for(changed)
        kv_set("cve.state", {"status": "ok", "trigger": trigger, "last_24h": last_24h, "finished": now_iso(), "fetched": len(records),
                             "changed": len(changed), "window": [start.isoformat(), end.isoformat()],
                             "api_key": bool(api_key), "groups": groups,
                             "runs": launched["runs"], "errors": launched["errors"]})
        log.info("CVE 수집: %d건 (새로 바뀐 것 %d건), 점검 실행 %d건", len(records), len(changed), len(launched["runs"]))
    except Exception as e:  # noqa: BLE001
        log.exception("CVE 수집 실패")
        kv_set("cve.state", {"status": "error", "trigger": trigger, "finished": now_iso(), "error": str(e)})
    finally:
        CVE_BUSY.discard("fetch")


def cve_next_fetch() -> datetime | None:
    if not kv_get("cve.auto", True):
        return None
    return compute_next("daily", {"time": kv_get("cve.time", "03:00")}, cve_tz(), datetime.now(timezone.utc))


async def cve_tick(now: datetime) -> None:
    nxt = kv_get("cve.next")
    if not kv_get("cve.auto", True):
        return
    if not nxt:
        n = cve_next_fetch()
        kv_set("cve.next", iso_utc(n))
        return
    if datetime.fromisoformat(nxt) <= now:
        kv_set("cve.next", iso_utc(compute_next("daily", {"time": kv_get("cve.time", "03:00")}, cve_tz(), now)))
        start_pipeline("schedule")


async def cve_after_run(run_id: str) -> None:
    try:
        process_cve_scan(run_id)
    except Exception:  # noqa: BLE001
        log.exception("CVE 점검 결과 반영 실패: %s", run_id)


def recategorize_cves() -> int:
    """저장된 CVE의 제품 분류를 지금 연결표로 다시 계산 (새 제품이 생기면 예전에 받은 CVE도 그 점검 플레이북에 연결됨)"""
    n = 0
    with db() as conn:
        for cid, mt, ct in conn.execute("SELECT id, matches, categories FROM cves").fetchall():
            matches = json.loads(mt or "[]")
            changed = False
            for m in matches:
                cat = cpe_category(m.get("vendor", ""), m.get("product", ""))
                if m.get("category") != cat:
                    m["category"], changed = cat, True
            cats = sorted({m["category"] for m in matches if m["category"]})
            if changed or cats != json.loads(ct or "[]"):
                conn.execute("UPDATE cves SET matches=?, categories=? WHERE id=?", (json.dumps(matches), json.dumps(cats), cid))
                n += 1
    if n:
        log.info("CVE %d건의 제품 분류를 다시 계산했습니다.", n)
    return n


def cve_startup() -> None:
    if cve_after_run not in AFTER_RUN_HOOKS:   # 실행 종료와 스케줄러에 CVE 처리를 연결
        AFTER_RUN_HOOKS.append(cve_after_run)
        TICK_HOOKS.append(cve_tick)
    init_cve_db()
    seed_cve_files()
    if recategorize_cves():
        evaluate_cves()
    with db() as conn:   # 콘솔이 꺼져 있는 동안 끝나 반영되지 않은 점검 결과
        ids = [r[0] for r in conn.execute("SELECT id FROM runs WHERE cve_processed=0 AND status NOT IN ('queued','running') "
                                          "AND (playbook LIKE 'cve/%' OR playbook LIKE 'cve-%') ORDER BY created_at")]
    for rid in ids:
        try:
            process_cve_scan(rid)
        except Exception:  # noqa: BLE001
            log.exception("CVE 점검 결과 반영 실패: %s", rid)
    nxt = kv_get("cve.next")   # 꺼져 있는 동안 10분 넘게 지난 수집은 건너뛰고 다음 시각으로
    if not nxt or datetime.fromisoformat(nxt) < datetime.now(timezone.utc) - MISSED_GRACE:
        kv_set("cve.next", iso_utc(cve_next_fetch()))
    if kv_get("cve.state", {}).get("status") == "running":
        kv_set("cve.state", {"status": "error", "finished": now_iso(), "error": "수집 중에 콘솔 서버가 다시 시작되었습니다."})
